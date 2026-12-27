// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Reads a PFSC container with zlib blocks. The ones with Kraken blocks are in ProsperoCompressedPfsFile.
#nullable enable
using LibProsperoPkg.Util;
using System;
using System.IO;
using System.IO.Compression;
using System.IO.MemoryMappedFiles;
using System.Runtime.InteropServices;

namespace LibProsperoPkg.PFS;

/// <summary>Gives access to the unpacked data of a container. Several threads can use it at the same time.</summary>
public class ProsperoPfscReader : IMemoryReader
{
    /// <summary>The first four bytes, "PFSC".</summary>
    public const int Magic = 0x43534650;

    private readonly IMemoryAccessor _container;
    private readonly Header _header;

    /// <summary>The place of each block, and the end of the last one.</summary>
    private readonly long[] _places;

    /// <summary>Opens a container.</summary>
    /// <param name="va">The container.</param>
    /// <exception cref="ArgumentException">The data is not a container.</exception>
    public ProsperoPfscReader(IMemoryAccessor va)
    {
        _container = va;
        _container.Read(0, out _header);
        if (_header.Magic != Magic)
            throw new ArgumentException("This is not a PFSC container.");
        if (_header.Version != 0)
            throw new ArgumentException($"The PFSC container has the version {_header.Version}. Its blocks are not packed with zlib.");
        // The list of the places is between the header and the first block.
        if (_header.BlockSize <= 0 || _header.BlockSize != _header.BlockSize2 || _header.DataLength < 0 || _header.PlacesStart < 0
            || _header.DataLength / _header.BlockSize >= (_header.DataStart - _header.PlacesStart) / sizeof(long))
            throw new ArgumentException("The header of the PFSC container is damaged.");

        _places = new long[(_header.DataLength / _header.BlockSize) + 1];
        _container.ReadArray(_header.PlacesStart, _places, 0, _places.Length);
    }

    /// <inheritdoc cref="ProsperoPfscReader(IMemoryAccessor)"/>
    public ProsperoPfscReader(MemoryMappedViewAccessor va) : this(new MemoryMappedViewAccessor_(va)) { }

    /// <inheritdoc cref="ProsperoPfscReader(IMemoryAccessor)"/>
    /// <param name="r">The container.</param>
    public ProsperoPfscReader(IMemoryReader r) : this(new MemoryAccessor(r)) { }

    /// <summary>The size of an unpacked block.</summary>
    public int SectorSize => _header.BlockSize;

    /// <summary>The size of the unpacked data.</summary>
    public long DataLength => _header.DataLength;

    /// <summary>Unpacks a block.</summary>
    /// <param name="idx">Number of the block.</param>
    /// <param name="output">Gets the data.</param>
    /// <exception cref="InvalidDataException">The block is damaged.</exception>
    public void ReadSector(int idx, byte[] output)
    {
        if (idx < 0 || idx >= _places.Length - 1)
            throw new ArgumentOutOfRangeException(nameof(idx), idx, "The container has no block with this number.");

        const int ZlibHeaderSize = 2;
        long place = _places[idx], size = _places[idx + 1] - place;
        if (size == _header.BlockSize)
        {
            _container.Read(place, output, 0, _header.BlockSize);
        }
        else if (size > _header.BlockSize)
        {
            // A block without data.
            output.AsSpan(0, _header.BlockSize).Clear();
        }
        else if (size < ZlibHeaderSize)
        {
            throw new InvalidDataException($"The block {idx} of the PFSC container is damaged.");
        }
        else
        {
            byte[] packed = new byte[size - ZlibHeaderSize];
            _container.Read(place + ZlibHeaderSize, packed, 0, packed.Length);
            using var stream = new DeflateStream(new MemoryStream(packed), CompressionMode.Decompress);
            stream.ReadExactly(output, 0, _header.BlockSize);
        }
    }

    /// <summary>Copies a part of the unpacked data into a stream.</summary>
    /// <param name="src">Place in the unpacked data.</param>
    /// <param name="count">Number of bytes.</param>
    /// <param name="dest">Gets the data.</param>
    public void Read(long src, long count, Stream dest) => Read(src, count, (data, start, length) => dest.Write(data, start, length));

    /// <summary>Copies a part of the unpacked data.</summary>
    /// <param name="src">Place in the unpacked data.</param>
    /// <param name="buffer">Gets the data.</param>
    /// <param name="offset">Place in <paramref name="buffer"/>.</param>
    /// <param name="count">Number of bytes.</param>
    public void Read(long src, byte[] buffer, int offset, int count) => Read(src, count, (data, start, length) =>
    {
        data.AsSpan(start, length).CopyTo(buffer.AsSpan(offset));
        offset += length;
    });

    private void Read(long position, long count, Action<byte[], int, int> write)
    {
        if (position < 0 || position + count > _header.DataLength)
            throw new ArgumentException("The PFSC container has no more data.");
        byte[] block = new byte[count > 0 ? _header.BlockSize : 0];
        while (count > 0)
        {
            int inside = (int)(position % _header.BlockSize), length = (int)Math.Min(_header.BlockSize - inside, count);
            ReadSector((int)(position / _header.BlockSize), block);
            write(block, inside, length);
            position += length;
            count -= length;
        }
    }

    /// <inheritdoc/>
    public void Dispose() => _container.Dispose();

    [StructLayout(LayoutKind.Sequential, Pack = 4, Size = 0x30)]
    private readonly struct Header
    {
        public readonly int Magic;
        public readonly int Version;
        public readonly int Unknown;
        public readonly int BlockSize;
        public readonly long BlockSize2;
        public readonly long PlacesStart;
        public readonly long DataStart;
        public readonly long DataLength;
    }
}
