// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The rights of a program as a file of their own (*.auth_info, 0x88 bytes): its authority ID, capabilities and
// attributes. Tools that dump programs write such files. ProsperoFself can put the rights into a signed program.
#nullable enable
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;

namespace LibProsperoPkg.Content;

/// <summary>The kind of an authority ID. It is the first byte of the ID.</summary>
public enum ProsperoAuthorityCategory : byte
{
    /// <summary>An unknown kind.</summary>
    Unknown = 0x00,

    /// <summary>Programs that other tools have fake-signed, 0x31.</summary>
    Fake = 0x31,

    /// <summary>Fake-signed programs of the publishing tools and of this library, 0x41.</summary>
    Test = 0x41,

    /// <summary>Programs of the store, 0x45.</summary>
    Genuine = 0x45,

    /// <summary>Programs of the console with special rights, 0x48.</summary>
    PrivilegedSystem = 0x48,
}

/// <summary>
/// The rights of a program: its authority ID, four numbers for its capabilities, four for its attributes, and 64 bytes that are
/// mostly zeros. The rights belong to a certain program, so the library never makes them up.
/// </summary>
public sealed class ProsperoSelfAuthInfo
{
    /// <summary>The size of the file.</summary>
    public const int Size = 0x88;

    /// <summary>The number of values for the capabilities.</summary>
    public const int CapabilityWordCount = 4;

    /// <summary>The number of values for the attributes.</summary>
    public const int AttributeWordCount = 4;

    /// <summary>The size of the last part.</summary>
    public const int ReservedSize = 0x40;

    private const int PaidOffset = 0x00;
    private const int CapabilitiesOffset = 0x08;
    private const int AttributesOffset = 0x28;
    private const int ReservedOffset = 0x48;

    private readonly ulong[] _capabilities;
    private readonly ulong[] _attributes;
    private readonly byte[] _reserved;

    private ProsperoSelfAuthInfo(ulong paid, ulong[] capabilities, ulong[] attributes, byte[] reserved)
    {
        Paid = paid;
        _capabilities = capabilities;
        _attributes = attributes;
        _reserved = reserved;
    }

    /// <summary>The authority ID.</summary>
    public ulong Paid { get; }

    /// <summary>The authority ID, with the same name as in <see cref="SelfExtInfo"/>.</summary>
    public ulong AuthorityId => Paid;

    /// <summary>The capabilities, at 0x08.</summary>
    public IReadOnlyList<ulong> Capabilities => _capabilities;

    /// <summary>The attributes, at 0x28.</summary>
    public IReadOnlyList<ulong> Attributes => _attributes;

    /// <summary>The last part, at 0x48.</summary>
    public ReadOnlySpan<byte> Reserved => _reserved;

    /// <summary>The kind of the authority ID.</summary>
    public ProsperoAuthorityCategory Category
    {
        get
        {
            byte top = (byte)(Paid >> 56);
            return top is (byte)ProsperoAuthorityCategory.Fake
                or (byte)ProsperoAuthorityCategory.Test
                or (byte)ProsperoAuthorityCategory.Genuine
                or (byte)ProsperoAuthorityCategory.PrivilegedSystem
                ? (ProsperoAuthorityCategory)top
                : ProsperoAuthorityCategory.Unknown;
        }
    }

    /// <summary>True for a fake-signed program (0x31 or 0x41).</summary>
    public bool IsFakeAuthority => Category is ProsperoAuthorityCategory.Fake or ProsperoAuthorityCategory.Test;

    /// <summary>True for a program of the store (0x45).</summary>
    public bool IsGenuineAuthority => Category == ProsperoAuthorityCategory.Genuine;

    /// <summary>True for a program of the console with special rights (0x48).</summary>
    public bool IsPrivilegedSystem => Category == ProsperoAuthorityCategory.PrivilegedSystem;

    /// <summary>True when the data is large enough.</summary>
    public static bool IsAuthInfo(ReadOnlySpan<byte> data) => data.Length >= Size;

    /// <summary>Reads the rights from the start of the data.</summary>
    /// <exception cref="InvalidDataException">There are not enough bytes.</exception>
    public static ProsperoSelfAuthInfo Parse(ReadOnlySpan<byte> data)
    {
        if (data.Length < Size)
            throw new InvalidDataException($"The file with the rights needs {Size} bytes. It has {data.Length}.");

        ulong paid = BinaryPrimitives.ReadUInt64LittleEndian(data[PaidOffset..]);

        var capabilities = new ulong[CapabilityWordCount];
        for (int i = 0; i < CapabilityWordCount; i++)
            capabilities[i] = BinaryPrimitives.ReadUInt64LittleEndian(data[(CapabilitiesOffset + i * 8)..]);

        var attributes = new ulong[AttributeWordCount];
        for (int i = 0; i < AttributeWordCount; i++)
            attributes[i] = BinaryPrimitives.ReadUInt64LittleEndian(data[(AttributesOffset + i * 8)..]);

        var reserved = data.Slice(ReservedOffset, ReservedSize).ToArray();

        return new ProsperoSelfAuthInfo(paid, capabilities, attributes, reserved);
    }

    /// <summary>Reads the rights from the current place of a stream.</summary>
    /// <exception cref="InvalidDataException">There are not enough bytes.</exception>
    public static ProsperoSelfAuthInfo Read(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var buffer = new byte[Size];
        int read = 0;
        while (read < Size)
        {
            int n = stream.Read(buffer, read, Size - read);
            if (n == 0)
                throw new InvalidDataException($"The file with the rights is not complete. It needs {Size} bytes.");
            read += n;
        }
        return Parse(buffer);
    }

    /// <summary>Reads a <c>*.auth_info</c> file.</summary>
    public static ProsperoSelfAuthInfo ReadFile(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        using var fs = File.OpenRead(path);
        return Read(fs);
    }

    /// <summary>Makes the rights from their values. Missing values are zeros.</summary>
    /// <param name="paid">The authority ID.</param>
    /// <param name="capabilities">Up to four values for the capabilities.</param>
    /// <param name="attributes">Up to four values for the attributes.</param>
    /// <param name="reserved">Up to 64 bytes for the last part.</param>
    /// <exception cref="ArgumentException">There are too many values.</exception>
    public static ProsperoSelfAuthInfo Create(
        ulong paid,
        ReadOnlySpan<ulong> capabilities = default,
        ReadOnlySpan<ulong> attributes = default,
        ReadOnlySpan<byte> reserved = default)
    {
        if (capabilities.Length > CapabilityWordCount)
            throw new ArgumentException($"There can be at most {CapabilityWordCount} capabilities.", nameof(capabilities));
        if (attributes.Length > AttributeWordCount)
            throw new ArgumentException($"There can be at most {AttributeWordCount} attributes.", nameof(attributes));
        if (reserved.Length > ReservedSize)
            throw new ArgumentException($"There can be at most {ReservedSize} bytes at the end.", nameof(reserved));

        var caps = new ulong[CapabilityWordCount];
        capabilities.CopyTo(caps);
        var attrs = new ulong[AttributeWordCount];
        attributes.CopyTo(attrs);
        var rsv = new byte[ReservedSize];
        reserved.CopyTo(rsv);

        return new ProsperoSelfAuthInfo(paid, caps, attrs, rsv);
    }

    /// <summary>The rights as they are in a file.</summary>
    public byte[] ToBytes()
    {
        var buffer = new byte[Size];
        var span = buffer.AsSpan();

        BinaryPrimitives.WriteUInt64LittleEndian(span[PaidOffset..], Paid);
        for (int i = 0; i < CapabilityWordCount; i++)
            BinaryPrimitives.WriteUInt64LittleEndian(span[(CapabilitiesOffset + i * 8)..], _capabilities[i]);
        for (int i = 0; i < AttributeWordCount; i++)
            BinaryPrimitives.WriteUInt64LittleEndian(span[(AttributesOffset + i * 8)..], _attributes[i]);
        _reserved.CopyTo(span[ReservedOffset..]);

        return buffer;
    }

    /// <summary>Writes the rights to the current place of a stream.</summary>
    public void Write(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        stream.Write(ToBytes(), 0, Size);
    }

    /// <summary>Writes a <c>*.auth_info</c> file.</summary>
    public void WriteFile(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        using var fs = File.Create(path);
        Write(fs);
    }
}
