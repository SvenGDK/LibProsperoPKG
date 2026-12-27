// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The entitlement key of an add-on: 16 bytes that are in its license. The application asks the console for them, for
// example to read encrypted files of the add-on.
#nullable enable
using System;
using System.Linq;

namespace LibProsperoPkg.License;

/// <summary>The entitlement key of an add-on. See the file header.</summary>
public sealed class ProsperoEntitlementKey
{
    /// <summary>Size of the key.</summary>
    public const int Size = 16;

    /// <summary>The bytes of the key.</summary>
    public required byte[] Value { get; init; }

    /// <summary>True for a key with only zeros. Add-ons that don't use their key have it.</summary>
    public bool IsZero => Value.All(b => b == 0);

    /// <summary>Makes a key from its bytes. They are copied.</summary>
    /// <exception cref="ArgumentException"><paramref name="value"/> does not have 16 bytes.</exception>
    public static ProsperoEntitlementKey FromBytes(ReadOnlySpan<byte> value)
    {
        if (value.Length != Size)
            throw new ArgumentException($"An entitlement key has {Size} bytes, not {value.Length}.", nameof(value));
        return new ProsperoEntitlementKey { Value = value.ToArray() };
    }

    /// <summary>Reads a key with 32 hexadecimal digits. Spaces around it and 0x in front of it are ignored.</summary>
    /// <exception cref="FormatException"><paramref name="hex"/> does not have 32 hexadecimal digits.</exception>
    public static ProsperoEntitlementKey ParseHex(string hex)
    {
        ArgumentNullException.ThrowIfNull(hex);
        string digits = hex.Trim();
        if (digits.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            digits = digits[2..];
        if (digits.Length != Size * 2)
            throw new FormatException($"An entitlement key has {Size * 2} hexadecimal digits, not {digits.Length}.");
        return new ProsperoEntitlementKey { Value = Convert.FromHexString(digits) };
    }

    /// <summary>The key with 32 lower-case hexadecimal digits.</summary>
    public string ToHex() => Convert.ToHexStringLower(Value);

    /// <inheritdoc/>
    public override string ToString() => ToHex();
}
