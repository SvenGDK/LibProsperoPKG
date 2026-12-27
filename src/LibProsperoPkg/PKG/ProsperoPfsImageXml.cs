// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The description of a package in the installation data (common/etc/pfsimage.xml): the values of
// param.json, all digests and sizes, the files of the container, the PlayGo chunk, and the outer and the
// inner file system with every file.
#nullable enable
using LibProsperoPkg.PFS;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace LibProsperoPkg.PKG;

/// <summary>Builds <c>pfsimage.xml</c>. See the file header.</summary>
internal sealed class ProsperoPfsImageXml
{
    private const int BlockSize = ProsperoOuterPfsTables.BlockSize;

    // Flags of the nodes in the inner file system.
    private const uint TableFlags = 0x20010, SystemFileFlags = 0x20030, SystemModuleFlags = 0x20050, ModuleFlags = 0x50;

    private readonly ProsperoInnerImagePlan _plan;
    private readonly ProsperoImageResult _image;
    private readonly ProsperoContainer _container;
    private readonly ProsperoPackageParam _param;

    /// <summary>Number of the first block of every file, by the number of its node.</summary>
    private readonly int[] _firstBlocks;

    private ProsperoPfsImageXml(ProsperoInnerImagePlan plan, ProsperoImageResult image, ProsperoContainer container, ProsperoPackageParam param)
    {
        (_plan, _image, _container, _param) = (plan, image, container, param);
        _firstBlocks = new int[plan.Nodes.Count];
        for (int i = plan.Blocks.Count - 1; i >= 0; i--)
        {
            if (plan.Blocks[i].File is { } file)
                _firstBlocks[file.Number] = i;
        }
    }

    /// <summary>Everything in front of the container.</summary>
    private long ContainerOffset => (long)_container.Header.cnt_region_offset;

    /// <summary>Builds the description.</summary>
    /// <param name="plan">The arrangement of the inner image.</param>
    /// <param name="image">The finished image.</param>
    /// <param name="container">The finished container.</param>
    /// <param name="param">The values of param.json.</param>
    public static byte[] Build(ProsperoInnerImagePlan plan, ProsperoImageResult image, ProsperoContainer container, ProsperoPackageParam param)
    {
        using var stream = new MemoryStream();
        var settings = new XmlWriterSettings { Indent = true, NewLineChars = "\n", Encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false) };
        using (XmlWriter writer = XmlWriter.Create(stream, settings))
        {
            writer.WriteStartDocument();
            new ProsperoPfsImageXml(plan, image, container, param).DescribePackage().WriteTo(writer);
        }
        // The publishing tools have no space in front of "/>". Values cannot contain these signs, because ">" is written as "&gt;".
        string text = Encoding.UTF8.GetString(stream.GetBuffer(), 0, (int)stream.Length).Replace(" />", "/>", StringComparison.Ordinal);
        return Encoding.UTF8.GetBytes(text + "\n");
    }

    // The elements with all files are only created while they are written.
    private XStreamingElement DescribePackage() => new("package-configuration",
        new XAttribute("version", "1.0"), new XAttribute("type", "package-info"),
        DescribeConfig(), DescribeDigests(), DescribeParams(), DescribeContainer(), DescribeMountImage(), DescribeEntries(), DescribeChunks(),
        DescribeOuterImage(), DescribeInnerImage());

    private XElement DescribeConfig()
    {
        ProsperoCntHeader header = _container.Header;
        string type = TypeOf(header.content_type);
        bool isApplication = IsApplication;
        uint version = isApplication ? _param.PackedContentVersion : 0;
        return new XElement("config", new XAttribute("version", Clean(_param.ContentVersion)), new XAttribute("metadata", 0), new XAttribute("primary", "yes"),
            new XElement("content-id", header.content_id),
            new XElement("primary-id", header.content_id),
            new XElement("longname", $"{header.content_id}-C{version:x8}-M{0:x16}-{type}"),
            new XElement("required-system-version", _param.DisplaySystemVersion),
            new XElement("drm-type", "none"),
            new XElement("content-type", "PS5" + type),
            isApplication ? Text("application-type", _param.ApplicationDrmType) : null,
            new XElement("num-of-images", 1),
            new XElement("package-size", header.package_size),
            new XElement("version-date", Hex8(header.version_date)),
            new XElement("version-hash", Hex8(header.version_hash)));
    }

    private bool IsApplication => _container.Header.content_type == ProsperoPkgBuilder.ContentTypeFor(ProsperoVolumeType.Application);

    private static string TypeOf(uint contentType)
        => contentType == ProsperoPkgBuilder.ContentTypeFor(ProsperoVolumeType.AdditionalContentData) ? "AC"
            : contentType == ProsperoPkgBuilder.ContentTypeFor(ProsperoVolumeType.AdditionalContentNoData) ? "AL"
            : "GD";

    private XElement DescribeDigests()
    {
        var digests = new XElement("digests", new XAttribute("version", "1.2"), new XAttribute("major-param-version", 0));
        foreach (var (name, id) in ((string, ProsperoCntGeneralDigest)[])
        [
            ("content", ProsperoCntGeneralDigest.ContentDigest), ("game", ProsperoCntGeneralDigest.GameDigest),
            ("header", ProsperoCntGeneralDigest.HeaderDigest), ("system", ProsperoCntGeneralDigest.SystemDigest),
            ("param", ProsperoCntGeneralDigest.ParamDigest), ("trophy", ProsperoCntGeneralDigest.TrophyDigest),
        ])
        {
            if (_container.Digests.TryGetValue(id, out byte[]? digest))
                digests.Add(Digest($"{name}-digest", digest));
        }
        digests.Add(Digest("package-digest", _container.PackageDigest));
        return digests;
    }

    private XElement DescribeParams() => new("params",
        IsApplication ? Text("applicationDrmType", _param.ApplicationDrmType) : null,
        new XElement("contentId", _container.ContentId),
        Text("contentVersion", _param.ContentVersion),
        Text("masterVersion", _param.MasterVersion),
        Text("requiredSystemSoftwareVersion", _param.RequiredSystemSoftwareVersion),
        _param.SdkVersion.Length > 0 ? Text("sdkVersion", _param.SdkVersion) : null,
        Text("titleName", _param.TitleName));

    private XElement DescribeContainer()
    {
        ProsperoCntHeader header = _container.Header;
        return new XElement("container", new XAttribute("nth-of-image", 1),
            new XElement("container-size", Hex16(header.cnt_region_size)),
            new XElement("mandatory-size", Hex16(header.mandatory_size)),
            new XElement("body-offset", Hex16(header.body_offset)),
            new XElement("body-size", Hex16(header.body_size)),
            Digest("body-digest", header.body_digest),
            header.promote_size > 0 ? new XElement("promote-size", Hex8(header.promote_size)) : null);
    }

    private XElement DescribeMountImage()
    {
        ProsperoCntHeader header = _container.Header;
        return new XElement("mount-image", new XAttribute("nth-of-image", 1), new XAttribute("nested-image", "yes"),
            new XElement("pfs-offset-align", Hex16(BlockSize)),
            new XElement("pfs-size-align", Hex16(BlockSize)),
            new XElement("pfs-image-offset", Hex16(header.pfs_image_offset)),
            new XElement("pfs-image-size", Hex16(header.pfs_image_size)),
            new XElement("fixed-info-size", Hex8(header.pfs_signed_size)),
            Digest("pfs-image-seed", header.image_seed),
            Digest("sblock-digest", header.pfs_image_digest),
            Digest("fixed-info-digest", header.pfs_signed_digest),
            new XElement("mount-image-offset", Hex16(header.mount_image_offset)),
            new XElement("mount-image-size", Hex16(header.mount_image_size)),
            new XElement("container-offset", Hex16(header.cnt_region_offset)),
            new XElement("supplemental-offset", Hex16(header.cnt_region_size)));
    }

    private XElement DescribeEntries() => new("entries", new XAttribute("nth-of-image", 1), new XAttribute("num", _container.Files.Count),
        _container.Files.Select(file => new XElement("entry",
            new XAttribute("offset", Hex8(file.Offset)), new XAttribute("size", Hex8(file.Size)), new XAttribute("name", file.Name))));

    /// <summary>Everything is in one chunk, see <see cref="ProsperoImageResult.Parts"/>.</summary>
    private XElement DescribeChunks()
    {
        const string All = "0xffffffffffffffff", Places = "0x0011";
        long total = ContainerOffset;
        IReadOnlyList<long> parts = _image.Parts;
        (string scenario, string chunk) = IsApplication ? ("Scenario #0", "Chunk #0") : ("", "");
        return new XElement("chunkinfo", new XAttribute("size", _container.PlayGoChunks.Length), new XAttribute("nested", "true"),
            new XAttribute("sdk", "0x00850000"), new XAttribute("disps", Places),
            new XElement("contentid", _container.ContentId),
            new XElement("languages", new XAttribute("default", 1), All),
            new XElement("scenarios", new XAttribute("num", 1), new XAttribute("default", 0), new XAttribute("groups", 0),
                new XElement("scenario", new XAttribute("id", 0), new XAttribute("type", 33), new XAttribute("name", scenario), Sizes("overall"), Sizes("default"))),
            new XElement("chunks", new XAttribute("num", 1), new XAttribute("default", All),
                new XElement("chunk", new XAttribute("id", 0), new XAttribute("flag", "0x80"), new XAttribute("locus", "0x03"),
                    new XAttribute("language", All), new XAttribute("disps", Places), new XAttribute("num", parts.Count),
                    new XAttribute("size", total), new XAttribute("name", chunk), string.Join(' ', Enumerable.Range(0, parts.Count)))),
            new XElement("outers", new XAttribute("num", parts.Count), new XAttribute("overlapped", 0), new XAttribute("language-overlapped", 0),
                parts.Select((size, i) => Part(i, i == 0 ? 0 : parts[0], size))));

        XElement Sizes(string name) => new(name, new XAttribute("initials", 1), new XAttribute("num", 1),
            new XAttribute("init-size", total), new XAttribute("total", total), 0);

        static XElement Part(int number, long offset, long size) => new("outer", new XAttribute("id", number), new XAttribute("image", 0),
            new XAttribute("offset", Hex16(offset)), new XAttribute("size", Hex16(size)), new XAttribute("chunks", 1));
    }

    private XElement DescribeOuterImage()
    {
        ProsperoOuterPfsTables outer = _image.Outer;
        return new XElement("pfs-image", new XAttribute("version", 2), new XAttribute("readonly", "true"), new XAttribute("offset", BlockSize),
            new XAttribute("metadata", ContainerOffset - _image.TablesOffset - BlockSize),
            new XElement("sblock", new XAttribute("signed", "true"), new XAttribute("encrypted", "true"), new XAttribute("ignore-case", "true"),
                new XAttribute("index-size", 32), new XAttribute("blocks", 1), new XAttribute("backups", 0),
                ImageSize(_image.ImageSize),
                NodeList(blocks: 1, nodes: 5, outer.NodesIndex, flags: 0),
                new XElement("seed", "0x" + Convert.ToHexString(_container.Header.image_seed)),
                new XElement("icv", "0x" + Convert.ToHexString(outer.SuperblockIcv))),
            new XElement("root", new XAttribute("size", BlockSize), new XAttribute("links", 1), new XAttribute("imode", Hex8(0x2000C)),
                new XAttribute("index", outer.RootIndex), new XAttribute("inode", 0), new XAttribute("name", ""),
                File(1, "inode_flat_path_table", 96, 0x2000C, outer.PathTableIndex, 1),
                new XElement("dir", new XAttribute("size", BlockSize), new XAttribute("links", 3), new XAttribute("imode", Hex8(0x0C)),
                    new XAttribute("index", outer.FolderIndex), new XAttribute("inode", 2), new XAttribute("name", "uroot"),
                    File(3, ProsperoOuterPfsTables.ImageName, _image.PackedSize, 0x0D, 0, _image.PackedBlocks,
                        new XAttribute("plain", _plan.End), Ratio(_image.PackedSize, _plan.End, _plan.Blocks)),
                    File(4, ProsperoNapsLayout.FileName, _image.BlockTable.Length, 0x0D, _image.PackedBlocks, outer.SuperblockIndex - _image.PackedBlocks))));

        static XElement File(int number, string name, long size, uint flags, int first, int count, params XAttribute[] packed)
            => new("file", new XAttribute("size", size), packed, new XAttribute("imode", Hex8(flags)), new XAttribute("index", Range(first, count)),
                new XAttribute("inode", number), new XAttribute("name", name));
    }

    private XStreamingElement DescribeInnerImage()
    {
        List<ProsperoInnerBlock> tables = _plan.Blocks.FindAll(b => b.Content == ProsperoInnerBlockContent.Tables);
        long tablesSize = tables.Sum(b => (long)b.PackedSize);
        return new XStreamingElement("nested-image", new XAttribute("version", 2), new XAttribute("readonly", "true"), new XAttribute("offset", 0),
            new XElement("sblock", new XAttribute("ignore-case", "true"), new XAttribute("index-size", 32), new XAttribute("blocks", 1), new XAttribute("backups", 0),
                ImageSize(_plan.End),
                NodeList(_plan.NodeBlocks, _plan.Nodes.Count, (_plan.TablesStart / BlockSize) + 1, flags: 0x10)),
            new XElement("metadata", new XAttribute("size", tablesSize), new XAttribute("plain", _plan.Tables.Length), Ratio(tablesSize, _plan.Tables.Length, tables),
                new XAttribute("offset", _image.TablesOffset), new XAttribute("poffset", _plan.TablesStart), new XAttribute("afid", _plan.Starts.Count - 2)),
            new XStreamingElement("root", new XAttribute("plain", BlockSize), new XAttribute("poffset", _plan.Nodes[0].Start), new XAttribute("links", 1),
                new XAttribute("imode", Hex8(TableFlags)), new XAttribute("inode", 0), new XAttribute("name", ""),
                _plan.Nodes.Skip(1).Take(3).Select(table => new XElement("file", new XAttribute("plain", table.TableSize), new XAttribute("poffset", table.Start),
                    new XAttribute("imode", Hex8(TableFlags)), new XAttribute("inode", table.Number), new XAttribute("name", table.Name))),
                DescribeFolder(_plan.Root)));
    }

    private XStreamingElement DescribeFolder(ProsperoInnerNode folder) => new("dir",
        new XAttribute("plain", folder.TableSize), new XAttribute("poffset", folder.Start), new XAttribute("links", folder.Links),
        SystemMode(folder, "0x4168", TableFlags), new XAttribute("inode", folder.Number), new XAttribute("name", folder.Name),
        folder.Folders.Select(DescribeFolder), folder.Files.Select(DescribeFile));

    private XElement DescribeFile(ProsperoInnerNode file)
    {
        if (file.Size == 0)
        {
            return new XElement("file", new XAttribute("plain", 0), new XAttribute("poffset", file.Start), SystemMode(file, "0x8168", SystemFileFlags),
                new XAttribute("inode", file.Number), new XAttribute("afid", file.FileId), new XAttribute("name", file.Name));
        }
        int count = (int)((file.Size + ProsperoInnerImagePlan.UnitSize - 1) / ProsperoInnerImagePlan.UnitSize);
        List<ProsperoInnerBlock> blocks = _plan.Blocks.GetRange(_firstBlocks[file.Number], count);
        long size = blocks.Sum(b => (long)b.PackedSize);
        return new XElement("file", new XAttribute("size", size), new XAttribute("plain", file.Size), file.IsModule ? null : Ratio(size, file.Size, blocks),
            new XAttribute("offset", blocks[0].Offset),
            SystemMode(file, "0x8168", file.IsModule ? SystemModuleFlags : SystemFileFlags),
            file.IsModule && !file.IsSystem ? new XAttribute("imode", Hex8(ModuleFlags)) : null,
            new XAttribute("inode", file.Number), new XAttribute("afid", file.FileId), new XAttribute("chunk", 0), new XAttribute("name", file.Name));
    }

    /// <summary>Only sce_sys and everything below it is described with its mode.</summary>
    private static XAttribute[] SystemMode(ProsperoInnerNode node, string mode, uint flags)
        => node.IsSystem ? [new XAttribute("mode", mode), new XAttribute("imode", Hex8(flags))] : [];

    private static XElement ImageSize(long size)
        => new("image-size", new XAttribute("block-size", BlockSize), new XAttribute("num", size / BlockSize), Hex16(size));

    private static XElement NodeList(int blocks, int nodes, long first, uint flags) => new("super-inode",
        new XAttribute("blocks", blocks), new XAttribute("inodes", nodes), new XAttribute("root", 0),
        new XElement("inode", new XAttribute("size", (long)blocks * BlockSize), new XAttribute("links", 1), new XAttribute("mode", "0x0000"),
            new XAttribute("imode", Hex8(flags)), new XAttribute("index", Range(first, blocks))));

    /// <summary>The packed size in percent and how many of the blocks are packed.</summary>
    private static XAttribute Ratio(long packed, long plain, List<ProsperoInnerBlock> blocks)
        => new("comp", $"{packed * 100 / plain}% ({blocks.Count(b => b.PackedSize < b.Size)}/{blocks.Count})");

    private static string Range(long first, int count) => count > 1 ? $"{first}-{first + count - 1}" : $"{first}";

    private static string Hex16(long value) => "0x" + value.ToString("x16", CultureInfo.InvariantCulture);
    private static string Hex16(ulong value) => "0x" + value.ToString("x16", CultureInfo.InvariantCulture);
    private static string Hex8(uint value) => "0x" + value.ToString("x8", CultureInfo.InvariantCulture);

    /// <summary>A digest has 16 bytes in every line.</summary>
    private static XElement Digest(string name, byte[] value) => new(name,
        "\n      " + string.Join("\n      ", value.Chunk(16).Select(line => string.Join(' ', line.Select(b => "0x" + b.ToString("x2", CultureInfo.InvariantCulture))))) + "\n    ");

    /// <summary>An element with a value of param.json.</summary>
    private static XElement Text(string name, string value) => new(name, Clean(value));

    /// <summary>Leaves out characters that are not allowed in XML.</summary>
    private static string Clean(string text)
    {
        var clean = new StringBuilder(text.Length);
        foreach (Rune rune in text.EnumerateRunes())
        {
            if (rune.Value > char.MaxValue || XmlConvert.IsXmlChar((char)rune.Value))
                clean.Append(rune.ToString());
        }
        return clean.ToString();
    }
}
