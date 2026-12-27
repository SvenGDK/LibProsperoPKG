// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The keys of packages and everything that is made with them.
#nullable enable
using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace LibProsperoPkg.Util;

/// <summary>Key derivation and encryption of packages.</summary>
public static class Crypto
{
    /// <summary>Derives a key for an image from its key and the seed in its superblock.</summary>
    /// <param name="ekpfs">The key of the image, see <see cref="ComputeKeys(string, string, uint, bool)"/>.</param>
    /// <param name="seed">The 16 bytes in the superblock.</param>
    /// <param name="index">1 for the encryption, 2 for signatures.</param>
    public static byte[] PfsGenCryptoKey(byte[] ekpfs, byte[] seed, uint index)
    {
        byte[] data = new byte[sizeof(uint) + seed.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(data, index);
        seed.CopyTo(data, sizeof(uint));
        return HMACSHA256.HashData(ekpfs, data);
    }

    /// <summary>Derives the tweak key and the data key for the encryption of an image (AES-XTS).</summary>
    /// <param name="ekpfs">The key of the image.</param>
    /// <param name="seed">The 16 bytes in the superblock.</param>
    /// <param name="newCrypt">True for the images of PS5 packages.</param>
    public static Tuple<byte[], byte[]> PfsGenEncKey(byte[] ekpfs, byte[] seed, bool newCrypt = false)
    {
        byte[] key = PfsGenCryptoKey(newCrypt ? HMACSHA256.HashData(ekpfs, seed) : ekpfs, seed, 1);
        return Tuple.Create(key[..16], key[16..]);
    }

    /// <summary>Derives the key for the signatures of an image.</summary>
    /// <inheritdoc cref="PfsGenEncKey"/>
    public static byte[] PfsGenSignKey(byte[] ekpfs, byte[] seed, bool newCrypt = false)
        => PfsGenCryptoKey(newCrypt ? HMACSHA256.HashData(ekpfs, seed) : ekpfs, seed, 2);

    /// <summary>
    /// Encrypts data with an RSA public key (exponent 65537, PKCS#1 v1.5). A part of the padding is random, so two
    /// results are never the same.
    /// </summary>
    /// <param name="modulus">The key, big-endian. The result has the same size.</param>
    /// <param name="data">The data.</param>
    public static byte[] RsaPkcs1EncryptKey(byte[] modulus, byte[] data)
    {
        using RSA rsa = RSA.Create();
        rsa.ImportParameters(new RSAParameters { Modulus = modulus, Exponent = [0x01, 0x00, 0x01] });
        return rsa.Encrypt(data, RSAEncryptionPadding.Pkcs1);
    }

    /// <summary>The SHA3-256 of data. It works on systems without this hash, too.</summary>
    public static byte[] Sha3_256(byte[] data) => ProsperoSha3.Hash(data);

    /// <summary>One of the seven keys of a package with SHA-256, as in PS4 packages and old PS5 packages.</summary>
    /// <inheritdoc cref="ComputeKeys(string, string, uint, bool)"/>
    public static byte[] ComputeKeys(string contentId, string passcode, uint index) => ComputeKeys(contentId, passcode, index, useSha3: false);

    /// <summary>
    /// One of the seven keys of a package: the hash of three parts, which are the hash of the number (big-endian), the hash of
    /// the content ID with 48 bytes, and the passcode. The key with the number 1 is the one of the image (EKPFS).
    /// </summary>
    /// <param name="contentId">The content ID with 36 characters.</param>
    /// <param name="passcode">The passcode with 32 characters.</param>
    /// <param name="index">Number of the key.</param>
    /// <param name="useSha3">True for SHA3-256, which PS5 packages use, false for SHA-256.</param>
    /// <exception cref="ArgumentException">The content ID or the passcode has a wrong length.</exception>
    public static byte[] ComputeKeys(string contentId, string passcode, uint index, bool useSha3)
    {
        if (contentId is not { Length: 36 })
            throw new ArgumentException("The content ID must have exactly 36 characters.", nameof(contentId));
        if (passcode is not { Length: 32 })
            throw new ArgumentException("The passcode must have exactly 32 characters.", nameof(passcode));

        Func<byte[], byte[]> hash = useSha3 ? Sha3_256 : SHA256.HashData;
        byte[] number = new byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32BigEndian(number, index);
        return hash([.. hash(number), .. hash(Encoding.ASCII.GetBytes(contentId.PadRight(48, '\0'))), .. Encoding.ASCII.GetBytes(passcode)]);
    }

    /// <summary>
    /// Encrypts or decrypts an entry of the package container (AES-128-CBC). Key and start value are the hash
    /// of the entry's row in the table of the container and one of the seven keys of the package.
    /// </summary>
    /// <param name="data">The data, a multiple of 16 bytes.</param>
    /// <param name="row">The 32 bytes of the entry in the table of the container.</param>
    /// <param name="keyIndex">Number of the key, taken from the flags of the entry.</param>
    /// <param name="contentId">The content ID with 36 characters.</param>
    /// <param name="passcode">The passcode with 32 characters.</param>
    /// <param name="encrypt">True to encrypt, false to decrypt.</param>
    internal static byte[] CryptEntry(ReadOnlySpan<byte> data, ReadOnlySpan<byte> row, uint keyIndex, string contentId, string passcode, bool encrypt)
    {
        byte[] hash = Sha3_256([.. row, .. ComputeKeys(contentId, passcode, keyIndex, useSha3: true)]);
        using var aes = Aes.Create();
        aes.Key = hash[16..];
        return encrypt
            ? aes.EncryptCbc(data, hash.AsSpan(0, 16), PaddingMode.None)
            : aes.DecryptCbc(data, hash.AsSpan(0, 16), PaddingMode.None);
    }

    /// <summary>
    /// Makes sce_sys/keystone from the passcode. The console uses it for the saved data of an application: 32 bytes with a name
    /// and the version 3, the keyed hash of the passcode, and the keyed hash of both.
    /// </summary>
    public static byte[] CreateKeystone(string passcode)
    {
        byte[] header = [.. "keystone"u8, 3, 0, 1, .. new byte[21]];
        byte[] fingerprint = HMACSHA256.HashData(CryptoKeys.keystone_hmac_key_ps5, Encoding.ASCII.GetBytes(passcode));
        byte[] start = [.. header, .. fingerprint];
        return [.. start, .. HMACSHA256.HashData(CryptoKeys.keystone_mac_data_ps5, start)];
    }

    /// <summary>Combines two arrays with XOR. The first one is changed.</summary>
    public static byte[] Xor(this byte[] a, byte[] b)
    {
        for (int i = 0; i < a.Length; i++)
            a[i] ^= b[i];
        return a;
    }
}
