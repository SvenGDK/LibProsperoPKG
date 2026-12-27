// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Data that is read at any place: files, streams and parts of them.
#nullable disable
using Microsoft.Win32.SafeHandles;
using System;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace LibProsperoPkg.Util;

static class MemoryReaderExtensions
{
    public static void Read<T>(this IMemoryReader reader, long pos, out T value) where T : struct
    {
        var single = new T[1];
        reader.ReadArray(pos, single, 0, 1);
        value = single[0];
    }

    public static void ReadArray<T>(this IMemoryReader reader, long pos, T[] value, int offset, int count) where T : struct
    {
        byte[] bytes = value as byte[] ?? new byte[Unsafe.SizeOf<T>() * count];
        bool isDirect = ReferenceEquals(bytes, value);
        reader.Read(pos, bytes, isDirect ? offset : 0, isDirect ? count : bytes.Length);
        if (!isDirect)
            MemoryMarshal.Cast<byte, T>(bytes).CopyTo(value.AsSpan(offset, count));
    }
}
public interface IMemoryAccessor : IMemoryReader
{
    void Read<T>(long pos, out T value) where T : struct;
    void ReadArray<T>(long pos, T[] value, int offset, int count) where T : struct;
}
public interface IMemoryReader : IDisposable
{
    void Read(long pos, byte[] buf, int offset, int count);
}
class MemoryAccessor : IMemoryAccessor
{
    private IMemoryReader reader;
    private long offset;
    public MemoryAccessor(IMemoryReader mr, long offset = 0)
    {
        // Efficient nesting of MemoryAccessors: eliminating long call chains to the base IMemoryReader
        if (mr is MemoryAccessor ma)
        {
            this.offset = offset + ma.offset;
            this.reader = ma.reader;
        }
        else
        {
            this.offset = offset;
            this.reader = mr;
        }
    }
    public void Dispose() { }
    public void Read<T>(long pos, out T value) where T : struct
    {
        reader.Read(pos + offset, out value);
    }
    public void Read(long pos, byte[] buf, int offset, int count)
    {
        reader.Read(pos + this.offset, buf, offset, count);
    }
    public void ReadArray<T>(long pos, T[] value, int offset, int count) where T : struct
    {
        reader.ReadArray(pos + this.offset, value, offset, count);
    }
}
class ChunkedMemoryReader : IMemoryReader
{
    private int chunkSize;
    private int[] chunks;
    private IMemoryReader reader;
    public ChunkedMemoryReader(IMemoryReader mr, int chunkSize, int[] chunks)
    {
        this.chunks = chunks;
        this.chunkSize = chunkSize;
        this.reader = mr;
    }

    public void Dispose()
    {
    }

    public void Read(long pos, byte[] buf, int offset, int count)
    {
        var chunkIdx = pos / chunkSize;
        while (count > 0)
        {
            int offsetIntoChunk = (int)(pos % chunkSize);
            int toReadFromChunk = Math.Min(chunkSize - offsetIntoChunk, count);
            reader.Read((long)chunks[chunkIdx++] * chunkSize + offsetIntoChunk, buf, offset, toReadFromChunk);
            pos += toReadFromChunk;
            offset += toReadFromChunk;
            count -= toReadFromChunk;
        }
    }
}
/// <summary>Reads whole blocks and keeps the last one. It is for one thread only.</summary>
internal sealed class BufferedMemoryReader(IMemoryReader reader, int blockSize) : IMemoryReader
{
    private readonly byte[] _block = new byte[blockSize];
    private long _number = -1;

    public void Read(long pos, byte[] buf, int offset, int count)
    {
        while (count > 0)
        {
            int inside = (int)(pos % blockSize), length = Math.Min(blockSize - inside, count);
            if (pos / blockSize != _number)
            {
                reader.Read(pos - inside, _block, 0, blockSize);
                _number = pos / blockSize;
            }
            _block.AsSpan(inside, length).CopyTo(buf.AsSpan(offset));
            pos += length;
            offset += length;
            count -= length;
        }
    }

    public void Dispose() { }
}

public class MemoryMappedViewAccessor_ : IMemoryAccessor
{
    private MemoryMappedViewAccessor _va;
    private bool shouldDispose;
    public MemoryMappedViewAccessor_(MemoryMappedViewAccessor v, bool shouldDispose = false)
    {
        _va = v;
        this.shouldDispose = shouldDispose;
    }

    public void Dispose()
    {
        if (shouldDispose)
            _va.Dispose();
    }

    public void Read<T>(long pos, out T value) where T : struct
    {
        _va.Read(pos, out value);
    }

    public void ReadArray<T>(long pos, T[] value, int offset, int count) where T : struct
    {
        _va.ReadArray(pos, value, offset, count);
    }

    public void Read(long pos, byte[] buf, int offset, int count)
    {
        if (_va.ReadArray(pos, buf, offset, count) != count)
            throw new EndOfStreamException("The file is shorter than its header says.");
    }
}

/// <summary>
/// Reads a file from a given place on. Several threads can use it at the same time.
/// </summary>
internal sealed class FileReader : IMemoryReader
{
    private readonly SafeFileHandle file;
    private readonly long start;

    public FileReader(SafeFileHandle file, long start) => (this.file, this.start) = (file, start);

    public void Read(long pos, byte[] buf, int offset, int count)
    {
        while (count > 0)
        {
            int read = RandomAccess.Read(file, buf.AsSpan(offset, count), start + pos);
            if (read == 0)
                throw new EndOfStreamException("The file is shorter than its header says.");
            pos += read;
            offset += read;
            count -= read;
        }
    }

    // The file belongs to the caller.
    public void Dispose() { }
}

public class StreamReader : IMemoryReader
{
    bool owns;
    long startOffset;
    System.IO.Stream stream;

    public StreamReader(System.IO.Stream s, long offset = 0, bool takeOwnership = false)
    {
        stream = s;
        owns = takeOwnership;
        startOffset = offset;
    }
    public void Dispose()
    {
        if (owns)
        {
            stream.Dispose();
        }
    }

    public void Read(long pos, byte[] buf, int offset, int count)
    {
        stream.Position = pos + startOffset;
        stream.ReadExactly(buf, offset, count);
    }
}
