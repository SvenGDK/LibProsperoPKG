// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// SHA3-256 for every system. .NET takes SHA-3 from the operating system, but Windows 10, the first
// versions of Windows 11 and macOS have none. The version in this file is used there.
#nullable enable
using System;
using System.Buffers.Binary;
using System.IO;
using System.Numerics;
using System.Security.Cryptography;

namespace LibProsperoPkg.Util;

/// <summary>
/// SHA3-256, the hash of all PS5 package parts. The static methods hash data at once, an instance hashes
/// several parts one after the other.
/// </summary>
internal sealed class ProsperoSha3 : IDisposable
{
    /// <summary>Size of a hash in bytes.</summary>
    public const int DigestLength = 32;

    /// <summary>Number of bytes that go into the state at once.</summary>
    private const int Rate = 136;

    private static readonly ulong[] RoundConstants =
    [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
        0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
        0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
        0x000000000000800A, 0x800000008000000A, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ];

    private readonly IncrementalHash? _system;
    private readonly ulong[] _state = [];
    private readonly byte[] _waiting = [];
    private int _waitingLength;

    /// <summary>Starts a hash over several parts.</summary>
    public ProsperoSha3()
    {
        if (UsesSystem)
        {
            _system = IncrementalHash.CreateHash(HashAlgorithmName.SHA3_256);
            return;
        }
        _state = new ulong[25];
        _waiting = new byte[Rate];
    }

    /// <summary>
    /// True when the operating system calculates the hashes. The tests switch it off to compare both versions.
    /// </summary>
    internal static bool UsesSystem { get; set; } = SHA3_256.IsSupported;

    /// <summary>The hash of <paramref name="data"/>.</summary>
    public static byte[] Hash(ReadOnlySpan<byte> data)
    {
        byte[] digest = new byte[DigestLength];
        Hash(data, digest);
        return digest;
    }

    /// <summary>Writes the hash of <paramref name="data"/> to <paramref name="destination"/>.</summary>
    public static void Hash(ReadOnlySpan<byte> data, Span<byte> destination)
    {
        if (UsesSystem)
        {
            SHA3_256.HashData(data, destination);
            return;
        }

        Span<ulong> state = stackalloc ulong[25];
        state.Clear();
        for (; data.Length >= Rate; data = data[Rate..])
            Absorb(state, data[..Rate]);
        Finish(state, data, destination);
    }

    /// <summary>The hash of a stream from its current position to its end.</summary>
    public static byte[] Hash(Stream data)
    {
        if (UsesSystem)
            return SHA3_256.HashData(data);

        using var hash = new ProsperoSha3();
        byte[] buffer = new byte[0x10000];
        for (int read; (read = data.Read(buffer, 0, buffer.Length)) > 0;)
            hash.Append(buffer.AsSpan(0, read));
        return hash.Finish();
    }

    /// <summary>Adds the next part.</summary>
    public void Append(ReadOnlySpan<byte> data)
    {
        if (_system is not null)
        {
            _system.AppendData(data);
            return;
        }

        if (_waitingLength > 0)
        {
            int missing = Math.Min(Rate - _waitingLength, data.Length);
            data[..missing].CopyTo(_waiting.AsSpan(_waitingLength));
            _waitingLength += missing;
            data = data[missing..];
            if (_waitingLength < Rate)
                return;
            Absorb(_state, _waiting);
            _waitingLength = 0;
        }
        for (; data.Length >= Rate; data = data[Rate..])
            Absorb(_state, data[..Rate]);
        data.CopyTo(_waiting);
        _waitingLength = data.Length;
    }

    /// <summary>The hash of all parts. The instance cannot be used again afterwards.</summary>
    public byte[] Finish()
    {
        if (_system is not null)
            return _system.GetHashAndReset();

        byte[] digest = new byte[DigestLength];
        Finish(_state, _waiting.AsSpan(0, _waitingLength), digest);
        return digest;
    }

    /// <inheritdoc/>
    public void Dispose() => _system?.Dispose();

    private static void Finish(Span<ulong> state, ReadOnlySpan<byte> rest, Span<byte> destination)
    {
        Span<byte> last = stackalloc byte[Rate];
        last.Clear();
        rest.CopyTo(last);
        last[rest.Length] = 0x06;
        last[Rate - 1] |= 0x80;
        Absorb(state, last);
        for (int i = 0; i < DigestLength / 8; i++)
            BinaryPrimitives.WriteUInt64LittleEndian(destination[(i * 8)..], state[i]);
    }

    /// <summary>Mixes one block into the state and runs the 24 rounds of Keccak-f[1600].</summary>
    private static void Absorb(Span<ulong> s, ReadOnlySpan<byte> block)
    {
        for (int i = 0; i < Rate / 8; i++)
            s[i] ^= BinaryPrimitives.ReadUInt64LittleEndian(block[(i * 8)..]);

        Span<ulong> t = stackalloc ulong[25];
        foreach (ulong constant in RoundConstants)
        {
            ulong c0 = s[0] ^ s[5] ^ s[10] ^ s[15] ^ s[20];
            ulong c1 = s[1] ^ s[6] ^ s[11] ^ s[16] ^ s[21];
            ulong c2 = s[2] ^ s[7] ^ s[12] ^ s[17] ^ s[22];
            ulong c3 = s[3] ^ s[8] ^ s[13] ^ s[18] ^ s[23];
            ulong c4 = s[4] ^ s[9] ^ s[14] ^ s[19] ^ s[24];
            ulong d0 = c4 ^ BitOperations.RotateLeft(c1, 1);
            ulong d1 = c0 ^ BitOperations.RotateLeft(c2, 1);
            ulong d2 = c1 ^ BitOperations.RotateLeft(c3, 1);
            ulong d3 = c2 ^ BitOperations.RotateLeft(c4, 1);
            ulong d4 = c3 ^ BitOperations.RotateLeft(c0, 1);

            t[0] = s[0] ^ d0;
            t[1] = BitOperations.RotateLeft(s[6] ^ d1, 44);
            t[2] = BitOperations.RotateLeft(s[12] ^ d2, 43);
            t[3] = BitOperations.RotateLeft(s[18] ^ d3, 21);
            t[4] = BitOperations.RotateLeft(s[24] ^ d4, 14);
            t[5] = BitOperations.RotateLeft(s[3] ^ d3, 28);
            t[6] = BitOperations.RotateLeft(s[9] ^ d4, 20);
            t[7] = BitOperations.RotateLeft(s[10] ^ d0, 3);
            t[8] = BitOperations.RotateLeft(s[16] ^ d1, 45);
            t[9] = BitOperations.RotateLeft(s[22] ^ d2, 61);
            t[10] = BitOperations.RotateLeft(s[1] ^ d1, 1);
            t[11] = BitOperations.RotateLeft(s[7] ^ d2, 6);
            t[12] = BitOperations.RotateLeft(s[13] ^ d3, 25);
            t[13] = BitOperations.RotateLeft(s[19] ^ d4, 8);
            t[14] = BitOperations.RotateLeft(s[20] ^ d0, 18);
            t[15] = BitOperations.RotateLeft(s[4] ^ d4, 27);
            t[16] = BitOperations.RotateLeft(s[5] ^ d0, 36);
            t[17] = BitOperations.RotateLeft(s[11] ^ d1, 10);
            t[18] = BitOperations.RotateLeft(s[17] ^ d2, 15);
            t[19] = BitOperations.RotateLeft(s[23] ^ d3, 56);
            t[20] = BitOperations.RotateLeft(s[2] ^ d2, 62);
            t[21] = BitOperations.RotateLeft(s[8] ^ d3, 55);
            t[22] = BitOperations.RotateLeft(s[14] ^ d4, 39);
            t[23] = BitOperations.RotateLeft(s[15] ^ d0, 41);
            t[24] = BitOperations.RotateLeft(s[21] ^ d1, 2);

            for (int row = 0; row < 25; row += 5)
            {
                ulong a = t[row], b = t[row + 1], c = t[row + 2], d = t[row + 3], e = t[row + 4];
                s[row] = a ^ (~b & c);
                s[row + 1] = b ^ (~c & d);
                s[row + 2] = c ^ (~d & e);
                s[row + 3] = d ^ (~e & a);
                s[row + 4] = e ^ (~a & b);
            }
            s[0] ^= constant;
        }
    }
}
