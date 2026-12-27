// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The parts of a packed half of a block: every command copies some literals and then repeats earlier bytes.
#nullable enable
namespace LibProsperoPkg.PFS.Compression.Oodle;

/// <summary>Some literals and the match behind them.</summary>
/// <param name="Start">Position of the first literal in the block.</param>
/// <param name="Literals">Number of literals.</param>
/// <param name="Length">Length of the match.</param>
/// <param name="Distance">How many bytes the match goes back.</param>
/// <param name="Slot">0, 1 or 2 for one of the last three distances, <see cref="NewDistance"/> for another one.</param>
internal readonly record struct KrakenCommand(int Start, int Literals, int Length, int Distance, int Slot)
{
    /// <summary>The slot of a distance that the command brings along.</summary>
    public const int NewDistance = 3;

    /// <summary>Position behind the match.</summary>
    public int End => Start + Literals + Length;
}

/// <summary>The last three distances, the newest one first. All of them are 8 at the start of a half.</summary>
internal struct KrakenLastDistances
{
    /// <summary>The smallest distance the format can store.</summary>
    public const int Smallest = 8;

    public int First, Second, Third;

    public KrakenLastDistances() => First = Second = Third = Smallest;

    /// <summary>Puts the distance of a command to the front.</summary>
    public void Use(int slot, int distance)
    {
        if (slot == 0)
            return;
        if (slot != 1)
            Third = Second;
        Second = First;
        First = distance;
    }
}
