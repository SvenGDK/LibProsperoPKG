// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The license of a fake-signed package: license.dat and license.info in sce_sys. Without them the console shows a
// lock on the application and does not start it. The publishing tools make the same files.
//
//   license.dat   a record of 1,024 bytes (see ProsperoRif) with
//     0x050  type 0x200 (test license), 0x10, content type, kind (3 = full, 2 = upgradable, 1 = demo, 0 = add-on)
//     0x260  first half of the SHA-256 of the content ID with 48 bytes
//     0x270  144 bytes, encrypted with AES-128-CBC. The value at 0x260 is the start vector:
//              the second half of the hash, 80 bytes 0, 16 bytes 0, the entitlement key, 16 bytes 0
//     0x300  signature over everything in front of it (RSA-2048, SHA-256)
//   license.info  512 bytes: content ID, entitlement key at 0x30, 1 at 0x40 for add-ons without data, content type
//                 at 0x44, 1 at 0x4C
//
// kstuff accepts a license when its type is 0x200 and both halves of the hash are right.
#nullable enable
using LibProsperoPkg.PKG;
using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace LibProsperoPkg.License;

/// <summary>Makes the license files of a fake-signed package. See the file header.</summary>
public static class ProsperoLicenseFiles
{
    /// <summary>Size of license.dat.</summary>
    public const int LicenseSize = ProsperoRif.RecordSize;

    /// <summary>Size of license.info.</summary>
    public const int InfoSize = 0x200;

    private const int IdSize = 0x30;
    private const int TypeField = 0x50;
    private const int HashField = 0x260;
    private const int SecretField = 0x270;
    private const int SecretSize = 0x90;
    private const int KeyInSecret = 0x70;
    private const int SignatureField = 0x300;
    private const int HalfHash = 16;

    private const string SignatureKeyResource = "LibProsperoPkg.Keys.Data.license_rsa_key.pem";

    /// <summary>The key of all test licenses.</summary>
    private static readonly byte[] SecretKey = Convert.FromHexString("96C2268D69261C8B1E3B6BFF2FE04E12");

    private static readonly Lazy<string> SignatureKey = new(() =>
    {
        using Stream stream = typeof(ProsperoLicenseFiles).Assembly.GetManifestResourceStream(SignatureKeyResource)
            ?? throw new InvalidOperationException("The library has no key for licenses.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    });

    /// <summary>Makes license.dat.</summary>
    /// <param name="contentId">The content ID with 36 characters.</param>
    /// <param name="type">The kind of the package.</param>
    /// <param name="drmType">applicationDrmType in param.json. Only applications have it.</param>
    /// <param name="entitlementKey">The key of an add-on with 16 bytes, or nothing.</param>
    /// <exception cref="ArgumentException">The content ID or the key has a wrong size.</exception>
    public static byte[] CreateLicense(string contentId, ProsperoVolumeType type, string? drmType = null, ReadOnlySpan<byte> entitlementKey = default)
    {
        byte[] hash = SHA256.HashData(IdOf(contentId)), secret = new byte[SecretSize], blob = new byte[ProsperoRif.KeyBlobSize];
        hash.AsSpan(HalfHash).CopyTo(secret);
        CheckKey(entitlementKey);
        entitlementKey.CopyTo(secret.AsSpan(KeyInSecret));
        hash.AsSpan(0, HalfHash).CopyTo(blob.AsSpan(HashField - ProsperoRif.KeyBlobOffset));
        using (Aes aes = Aes.Create())
        {
            aes.Key = SecretKey;
            aes.EncryptCbc(secret, hash.AsSpan(0, HalfHash), blob.AsSpan(SecretField - ProsperoRif.KeyBlobOffset), PaddingMode.None);
        }

        byte kind = ProsperoPkgBuilder.IsAdditionalContent(type) ? (byte)0 : KindOf(drmType);
        byte[] license = new ProsperoRif
        {
            Version = 1,
            ContentId = contentId,
            FormatDescriptor = [0x02, 0x00, 0x00, 0x10, 0x00, (byte)ProsperoPkgBuilder.ContentTypeFor(type), 0x00, kind],
            KeyBlob = blob,
        }.ToBytes();
        using RSA rsa = RSA.Create();
        rsa.ImportFromPem(SignatureKey.Value);
        rsa.SignData(license.AsSpan(0, SignatureField), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CopyTo(license, SignatureField);
        return license;
    }

    /// <summary>Makes license.info.</summary>
    /// <inheritdoc cref="CreateLicense"/>
    public static byte[] CreateInfo(string contentId, ProsperoVolumeType type, ReadOnlySpan<byte> entitlementKey = default)
    {
        byte[] info = new byte[InfoSize];
        IdOf(contentId).CopyTo(info, 0);
        CheckKey(entitlementKey);
        entitlementKey.CopyTo(info.AsSpan(IdSize));
        BinaryPrimitives.WriteUInt32BigEndian(info.AsSpan(0x40), type == ProsperoVolumeType.AdditionalContentNoData ? 1u : 0);
        BinaryPrimitives.WriteUInt32BigEndian(info.AsSpan(0x44), ProsperoPkgBuilder.ContentTypeFor(type));
        BinaryPrimitives.WriteUInt32BigEndian(info.AsSpan(0x4C), 1);
        return info;
    }

    /// <summary>Checks a license the way kstuff does it. The license of a store fails, because only the console can read it.</summary>
    /// <param name="license">The content of license.dat.</param>
    /// <param name="error">What is wrong, or <see langword="null"/>.</param>
    public static bool IsTestLicense(ReadOnlySpan<byte> license, out string? error)
    {
        error = null;
        if (license.Length < LicenseSize || !license.StartsWith(ProsperoRif.Magic))
        {
            error = "This is not a license.";
            return false;
        }
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes], secret = stackalloc byte[SecretSize];
        SHA256.HashData(license.Slice(0x20, IdSize), hash);
        if (BinaryPrimitives.ReadUInt16BigEndian(license[TypeField..]) != 0x200 || !license.Slice(HashField, HalfHash).SequenceEqual(hash[..HalfHash]))
        {
            error = "This is not a test license.";
            return false;
        }
        using Aes aes = Aes.Create();
        aes.Key = SecretKey;
        aes.DecryptCbc(license.Slice(SecretField, SecretSize), hash[..HalfHash], secret, PaddingMode.None);
        if (!secret[..HalfHash].SequenceEqual(hash[HalfHash..]))
        {
            error = "The encrypted part of the license does not belong to its content ID.";
            return false;
        }
        return true;
    }

    private static byte KindOf(string? drmType) => drmType?.ToLowerInvariant() switch
    {
        "demo" => 1,
        "upgradable" => 2,
        _ => 3,
    };

    /// <summary>The content ID with zeros behind it.</summary>
    private static byte[] IdOf(string contentId)
    {
        if (contentId is not { Length: 36 })
            throw new ArgumentException("The content ID must have exactly 36 characters.", nameof(contentId));
        byte[] id = new byte[IdSize];
        Encoding.ASCII.GetBytes(contentId, id);
        return id;
    }

    private static void CheckKey(ReadOnlySpan<byte> entitlementKey)
    {
        if (entitlementKey.Length is not (0 or ProsperoEntitlementKey.Size))
            throw new ArgumentException($"The entitlement key must have {ProsperoEntitlementKey.Size} bytes.", nameof(entitlementKey));
    }
}
