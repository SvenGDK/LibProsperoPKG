// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Finds earlier places in a block that have the same bytes as a position.
//
// The matcher adds the bytes from each position to the end of the block to a tree. A node of the tree
// stands for some bytes that occur at several positions, and its children start with different bytes behind
// them. So the way down the tree gives the longest match, and the nodes on the way give shorter matches at
// smaller distances.
//
// The way of the next position has the same bytes without the first one. Each node remembers the node with
// these bytes, so the search goes on there and does not start at the top again.
#nullable enable
using System;
using System.Buffers;
using System.Runtime.CompilerServices;

namespace LibProsperoPkg.PFS.Compression.Oodle;

/// <summary>Finds the matches of all positions of a block.</summary>
internal sealed class KrakenSuffixTrieMatcher : IDisposable
{
    /// <summary>Largest number of matches for a position.</summary>
    public const int PairsPerPosition = 4;

    /// <summary>Numbers in the table for each position: a length and a distance for each match.</summary>
    public const int IntsPerPosition = PairsPerPosition * 2;

    /// <summary>The first bytes select a tree, so a match has at least this length.</summary>
    private const int FirstBytes = 2;

    /// <summary>The last bytes of a block have no matches.</summary>
    private const int BytesAtEnd = 4;

    /// <summary>The shorter matches of a position have at least this length.</summary>
    private const int ShortestPart = 3;

    /// <summary>
    /// This many nodes on the way up learn the new position. The matches of the other ones stay farther
    /// away than needed, which saves a lot of time.
    /// </summary>
    private const int NodesToUpdate = 16;

    /// <summary>
    /// Some bytes that occur at several positions. A link to a node is its number. A negative link is the
    /// complement of a position whose bytes occur only once.
    /// </summary>
    private struct Node
    {
        /// <summary>The last known position of the bytes.</summary>
        public int Position;

        /// <summary>Number of bytes.</summary>
        public int Length;

        /// <summary>The node above this one, or 0.</summary>
        public int Parent;

        /// <summary>The node with the same bytes without the first one, or 0 when it is not known yet.</summary>
        public int Shorter;

        /// <summary>Place of the children in the lists.</summary>
        public int Children;

        public int ChildCount, ChildRoom;
    }

    private readonly byte[] _data;
    private readonly int[] _trees;
    private readonly Node[] _nodes;
    private int _nodeCount = 1;

    // The first byte of each child and the link to it.
    private byte[] _childBytes;
    private int[] _childLinks;
    private int _childCount;

    // What the last position leaves for the next one: the node to go on with, the length of its match, and
    // the node that still needs its link to a shorter one.
    private int _next, _lastLength, _unlinked;

    /// <param name="data">The block.</param>
    public KrakenSuffixTrieMatcher(byte[] data)
    {
        _data = data;
        _trees = ArrayPool<int>.Shared.Rent(1 << 16);
        _nodes = ArrayPool<Node>.Shared.Rent(data.Length);
        _childBytes = ArrayPool<byte>.Shared.Rent(2 * data.Length);
        _childLinks = ArrayPool<int>.Shared.Rent(2 * data.Length);
        Array.Clear(_trees);
        _nodes[0] = default;
    }

    public void Dispose()
    {
        ArrayPool<int>.Shared.Return(_trees);
        ArrayPool<Node>.Shared.Return(_nodes);
        ArrayPool<byte>.Shared.Return(_childBytes);
        ArrayPool<int>.Shared.Return(_childLinks);
    }

    /// <summary>
    /// Finds the matches of all positions. The first match of a position is the longest one. Each of the
    /// others is shorter and has a smaller distance. A length of 0 ends the list when there are fewer than
    /// four. The matches can go up to the end of the block.
    /// </summary>
    /// <param name="matches">Gets <see cref="IntsPerPosition"/> numbers for each position.</param>
    public void Run(Span<int> matches)
    {
        int end = Math.Max(0, _data.Length - BytesAtEnd), position = 0, distance = 0;
        for (; position < end; position++)
        {
            Span<int> pairs = matches.Slice(position * IntsPerPosition, IntsPerPosition);
            int length = Add(position, out int earlier, out int parent);
            distance = position - earlier;
            if (length == _data.Length - position)
                break;
            pairs[0] = length;
            pairs[1] = distance;
            if (length > 0)
                AddShorterMatches(pairs, position, parent);
        }

        // When a match goes up to the end of the block, all positions behind it have the same one.
        for (; position < _data.Length; position++)
        {
            Span<int> pairs = matches.Slice(position * IntsPerPosition, IntsPerPosition);
            pairs[0] = position < end ? _data.Length - position : 0;
            pairs[1] = distance;
            pairs[2] = 0;
        }
    }

    /// <summary>Adds the matches of the nodes above, and tells these nodes the new position.</summary>
    private void AddShorterMatches(Span<int> pairs, int position, int node)
    {
        int count = 2;
        for (int left = NodesToUpdate; node != 0; left--)
        {
            ref Node current = ref _nodes[node];
            int distance = position - current.Position;
            if (count < IntsPerPosition && distance < pairs[count - 1])
            {
                if (current.Length < ShortestPart)
                    break;
                pairs[count] = current.Length;
                pairs[count + 1] = distance;
                count += 2;
            }
            if (left == 0)
                break;
            current.Position = position;
            node = current.Parent;
        }
        if (count < IntsPerPosition)
            pairs[count] = 0;
    }

    /// <summary>Adds the bytes from a position to the end of the block to the tree.</summary>
    /// <param name="position">The position.</param>
    /// <param name="earlier">Position of the longest match.</param>
    /// <param name="parent">The node above the new entry.</param>
    /// <returns>Length of the longest match, 0 when there is none.</returns>
    private int Add(int position, out int earlier, out int parent)
    {
        int rest = _data.Length - position, node = _next, length = _nodes[node].Length;
        parent = 0;
        ref int link = ref _trees[_data[position] | _data[position + 1] << 8];
        if (node == 0)
        {
            length = FirstBytes;
            if (link == 0)
            {
                link = ~position;
                earlier = position;
                _lastLength = 0;
                return 0;
            }
        }

        int linked = 0, unlinked = 0, shorter = _unlinked == 0 ? int.MaxValue : _nodes[_nodes[_unlinked].Shorter].Length;
        while (true)
        {
            if (node != 0)
            {
                LinkShorter(node, length, ref shorter);
                earlier = _nodes[node].Position;
                if (length == rest)
                    return length;
                if (_nodes[node].Shorter != 0)
                    linked = node;
                else
                    unlinked = node;

                parent = node;
                int child = FindChild(node, _data[position + length]);
                if (child < 0)
                {
                    AddChild(node, _data[position + length], ~position);
                    _unlinked = unlinked != 0 ? unlinked : linked;
                    break;
                }
                link = ref _childLinks[child];
                length++;
            }

            // Go on to the end of the child. The match of the position before was one byte longer, so these
            // bytes are equal without a look at them.
            int end = link < 0 ? int.MaxValue : _nodes[link].Length;
            earlier = link < 0 ? ~link : _nodes[link].Position;
            length = Math.Min(Math.Max(length, _lastLength - 1), end);
            length += CountEqual(position + length, earlier + length, Math.Min(end, rest) - length);
            if (length < end)
            {
                if (length == rest)
                    return length;

                // The bytes differ here, so a new node takes the place of the child.
                int old = link, added = _nodeCount++;
                link = added;
                if (old > 0)
                    _nodes[old].Parent = added;
                _nodes[added] = new Node { Position = position, Length = length, Parent = parent };
                AddChild(added, _data[position + length], ~position);
                AddChild(added, _data[earlier + length], old);
                LinkShorter(added, length, ref shorter);
                _unlinked = added;
                break;
            }
            node = link;
        }

        _next = _nodes[linked].Shorter;
        _lastLength = length;
        return length;
    }

    /// <summary>
    /// Gives the last node without a good link to a shorter one a new link, when the node on the way fits.
    /// </summary>
    /// <param name="node">A node on the way down.</param>
    /// <param name="length">Number of its bytes.</param>
    /// <param name="shorter">Number of bytes of the node that the link leads to so far.</param>
    private void LinkShorter(int node, int length, ref int shorter)
    {
        if (length <= shorter)
            return;
        ref Node longer = ref _nodes[_unlinked];
        if (length < longer.Length)
        {
            longer.Shorter = node;
            shorter = length;
        }
        else
        {
            shorter = int.MaxValue;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private int CountEqual(int position, int earlier, int count)
        => count == 0 || _data[position] != _data[earlier] ? 0 : _data.AsSpan(position, count).CommonPrefixLength(_data.AsSpan(earlier, count));

    /// <summary>Finds the child that starts with a byte.</summary>
    /// <returns>Place of its link, or -1.</returns>
    private int FindChild(int node, byte value)
    {
        int start = _nodes[node].Children;
        int i = _childBytes.AsSpan(start, _nodes[node].ChildCount).IndexOf(value);
        return i < 0 ? i : start + i;
    }

    private void AddChild(int node, byte value, int link)
    {
        ref Node parent = ref _nodes[node];
        if (parent.ChildCount == parent.ChildRoom)
        {
            int room = Math.Max(2, 2 * parent.ChildRoom);
            if (_childCount + room > Math.Min(_childBytes.Length, _childLinks.Length))
            {
                Grow(ref _childBytes);
                Grow(ref _childLinks);
            }
            _childBytes.AsSpan(parent.Children, parent.ChildCount).CopyTo(_childBytes.AsSpan(_childCount));
            _childLinks.AsSpan(parent.Children, parent.ChildCount).CopyTo(_childLinks.AsSpan(_childCount));
            parent.Children = _childCount;
            parent.ChildRoom = room;
            _childCount += room;
        }
        int i = parent.Children + parent.ChildCount++;
        _childBytes[i] = value;
        _childLinks[i] = link;
    }

    private static void Grow<T>(ref T[] array)
    {
        T[] larger = ArrayPool<T>.Shared.Rent(2 * array.Length);
        array.CopyTo(larger, 0);
        ArrayPool<T>.Shared.Return(array);
        array = larger;
    }
}
