# Package format

How a package for the PS5 is built. The offsets are hexadecimal. The first block and the image are little-endian, the container and
licenses are big-endian.

The files in `src/LibProsperoPkg` have more details at their beginning. This page names them.

---

## 1. Overview

A package has four parts:

| Part | Size | Content |
|---|---|---|
| First block (`\x7FFIH`) | 64 KiB | Places, sizes and hashes of the other parts, see [5](#5-first-block) |
| Image | Whole blocks of 64 KiB | The files of the application, see [3](#3-the-image) |
| Container (`\x7FCNT`) | Whole blocks of 64 KiB, at least two | `param.json`, pictures, trophies, license and all hashes, see [2](#2-the-container) |
| Installation data | Rest | A ZIP archive with a description of the package, see [6](#6-installation-data) |

---

## 2. The container

`PKG/ProsperoContainerBuilder.cs` builds it.

### 2.1 Header

| Offset | Content |
|---|---|
| `0x00` | `7F 43 4E 54` (`\x7FCNT`) |
| `0x04` | `0x00020001` |
| `0x10` | Number of entries, again at `0x16` with 2 bytes |
| `0x18` | Place of the entry table |
| `0x20` / `0x28` | Place (`0x2000`) and size of the data |
| `0x30` | Place of `imagedigs.dat`. The console installs everything in front of it first |
| `0x40` | Content ID with 36 characters in a field of 48 bytes |
| `0x70` | License type: `0x10` with a license, 0 without one |
| `0x74` | Content type: `0x20` application, `0x21` add-on, `0x22` add-on without data |
| `0x78` | Flags: `0x02020000`, or 0 for an add-on without data, and `0x08000000` with a license |
| `0x7C` | Size of the container, 0 for add-ons |
| `0x9C` | 1 with a license |
| `0x100` | SHA3-256 of the entries `0x10`, `0x20`, `0x80`, `0x100` and `0x01` |
| `0x120` | The same without entry `0x01` and with only the first six rows of the entry table |
| `0x140` / `0x160` | SHA3-256 of entry `0x01` and of the data |
| `0x410` / `0x418` | Place and size of the image. The place is always `0x10000` |
| `0x428` / `0x430` | Size of first block, image and container |
| `0x440` | SHA3-256 of the superblock |
| `0x460` | SHA3-256 of the first block |
| `0x4A0` | The seed of the image with 16 bytes |
| `0x4B0` / `0x4B8` | Place and size of the container |
| `0x510` | Place and size of the image key and of `imagedigs.dat`. Their hashes follow at `0x520` |
| `0xFE0` | Seal: SHA3-256 of everything in front of it |
| `0x1000` | Signature of the first `0x1000` bytes with RSA-3072 |

### 2.2 Entries

The entry table has a row of 32 bytes for each entry, sorted by number:

| Offset | Content |
|---|---|
| `0x00` | Number |
| `0x04` | Place of its name in entry `0x200`, 0 for entries without a name (below `0x1000`) |
| `0x08` | Flags. `0x80000000` means encrypted |
| `0x0C` | Number of the key in the bits 12 to 15 |
| `0x10` / `0x14` | Place and size |

The data has another order: the six tables, `param.json`, license and network files, `imagedigs.dat`, then all others by their number.
Every entry starts at a multiple of 16 bytes.

**Encrypted entries.** `license.dat`, `nptitle.dat` and all `npbind.dat` use key 3, `license.info` uses key 2. The data is filled with zeros
up to a multiple of 16 bytes and encrypted with AES-128-CBC. The SHA3-256 of the row and the key gives 32 bytes: the start vector and the
AES key. The key itself comes from the content ID, the passcode and its number. Hashes cover the encrypted data.

### 2.3 Numbers

| Number | Entry |
|---|---|
| `0x0001` | SHA3-256 of every entry. Its own row is empty |
| `0x0010` / `0x0020` | Keys of the entries / key of the image |
| `0x0080` | Digests of several entries together, see 2.4 |
| `0x0100` / `0x0200` | Entry table / names |
| `0x0400` / `0x0401` | `license.dat` / `license.info` |
| `0x0402` / `0x0403` / `0x0404` | `nptitle.dat` / `npbind.dat` / `selfinfo.dat` |
| `0x0407` / `0x0408` | `target-deltainfo.dat` / `origin-deltainfo.dat` |
| `0x040A` | `imagedigs.dat`: the SHA3-256 of every 64 KiB of the image, each one stored backwards |
| `0x1001` | `playgo-chunk.dat` |
| `0x1004` / `0x1005` | `pronunciation.xml` / `pronunciation.sig` |
| `0x1006` / `0x100D` | `pic1.png` / `save_data.png` |
| `0x1007` | `pubtoolinfo.dat` |
| `0x1200` / `0x1220` / `0x1240` | `icon0.png` / `pic0.png` / `snd0.at9` |
| `0x1241` and `0x12C1` on | `pic1_NN.png` and `pic1_NN.dds` for single languages |
| `0x1260` on | `changeinfo/changeinfo.xml` and `changeinfo_NN.xml` |
| `0x1280` / `0x12A0` / `0x12C0` | `icon0.dds` / `pic0.dds` / `pic1.dds` |
| `0x1480` on / `0x14A0` on | `trophy2/trophyNN.ucp` / `uds/udsNN.ucp` |
| `0x1600` on | `keymap_rp`, pictures for Remote Play |
| `0x2000` | `param.json` |
| `0x2010` / `0x2011` | `playgo-hash-table.dat` / `playgo-ficm.dat` |
| `0x2020` / `0x2021` | `uds/npbind.dat` / `trophy2/npbind.dat` |
| `0x2040` on / `0x2060` on | `pic2.png` and `pic2_NN.png` / `pic2.dds` and `pic2_NN.dds` |

`PKG/ProsperoCntEntryNames.cs` has all of them.

### 2.4 Digests of several entries

Entry `0x80` has these values. All of them are SHA3-256:

| Digest | Data |
|---|---|
| Content | Header `0x40` to `0x78`, game digest, 32 zeros |
| Game, target | The superblock of the image |
| Header | Header `0x00` to `0x40` and `0x400` to `0x480` |
| Param | `param.json` |
| System, PlayGo, trophy | The digests of all entries of the group, sorted by number |

---

## 3. The image

There are two images. The **outer image** has two files: `pfs_image.dat` and `naps_pkg_layout.dat`. The first one is the packed **inner
image** with the files of the application, the second one is its block table.

### 3.1 Outer image

`PFS/ProsperoOuterPfsTables.cs` builds it from blocks of 64 KiB:

1. `pfs_image.dat`
2. `naps_pkg_layout.dat`
3. superblock
4. nodes with 712 bytes each: root, path table, `uroot` and both files
5. list of the root, path table, block lists, list of `uroot`

A node names every block of its file with 36 bytes: its SHA3-256 and its number. The first 12 blocks are in the node, the next 1,820 in a list,
all others in lists that another list names. The limit is 12 + 1,820 + 1,820² blocks, which is 202 GiB.

### 3.2 Inner image

`PFS/ProsperoInnerImagePlan.cs` arranges it. Unpacked it has three parts:

| Part | Content |
|---|---|
| Files | `sce_sys` first, then all others in the order of their upper-case paths, folder by folder. One follows the other without space |
| Empty area | Between 3.75 and 4 MiB, up to a multiple of 256 KiB. An image without data has none |
| Tables | Superblock, nodes with 168 bytes, list of the root, three tables, one list for every folder |

| Table | Content |
|---|---|
| `inode_flat_path_table` | Hash of the path, node, kind and number of every file and folder |
| `apr_flat_path_table` | Hash of the path, size and number of every file outside of `sce_sys` |
| `afid_to_ino_table` | Node of every file by its number, -1 for gaps, the empty area and the tables |

### 3.3 Packed blocks

`PFS/ProsperoInnerImageWriter.cs` writes them. The files are cut into blocks of 256 KiB, and one packed block follows the other:

- A block is packed with Kraken in two halves of 128 KiB. It is stored when that saves less than 1/16.
- Signed programs (`54 14 F5 EE`) are always stored, because the console maps them into memory.
- Programs, other files, the empty area and the tables start at a multiple of 64 KiB each.
- Blocks with the same content are stored once. This does not apply to programs and tables.
- The console reads 4 KiB at once. An array with coded bytes has the size of its first stream in two bytes, and these two never lie on both
  sides of a border of 4 KiB. When that would happen, one byte in front of the block stays free. This is the case for about 1 of 1,600 blocks.

### 3.4 Block table

`naps_pkg_layout.dat` has the place of every block. Nothing in the image can be read without it. `PKG/ProsperoNapsLayout.cs` describes
every bit:

| Part | Bytes | Content |
|---|---|---|
| Header | 16 | Number of starts, units, blocks of 64 KiB, records and patterns |
| Blocks | 8 each | Empty, one for every 64 KiB of `pfs_image.dat` |
| Patterns | 8 each | Orders for the bytes of a block, see below |
| Starts | 6 each | Place of every file and every gap in the unpacked image, then the empty area, the tables and the end |
| Index | 10 each | Number of the first record for every unit of 256 KiB, for 8 units each |
| Records | 9 each | A block or a full position, on a multiple of 8 |

A record of a block has its place in the package and in the unpacked image (both modulo 256 KiB), the packed size of its first half and the
kind of both halves. Its packed size follows from the next record. A full position has the complete place in the package. It is there when a
block does not follow the one in front of it, and every 16th record is one.

At most 32 records belong to a unit. When more small files would start in the same 256 KiB, the next one moves to the same place of the following
unit. This **gap** exists only in the unpacked image.

**Patterns.** A block can have its bytes in another order before it is packed, for example all first bytes of a list of numbers in front of all
second ones. The number of the pattern is in the highest 4 bits of the record. The publishing tools use none in normal builds, and this
library uses none either. It can read them (`PFS/Compression/ProsperoPfsShuffle.cs`).

### 3.5 Encryption

The image of a fake-signed package is not encrypted. Packages of the publishing tools are encrypted like this:

1. The content ID and the passcode give the key EKPFS (SHA3-256).
2. EKPFS and the 16 bytes in the superblock at `0x370` give two keys for AES-128-XTS.
3. Every 64 KiB are one unit. The number of a block of `pfs_image.dat` is its place, all other blocks also have bit 47 set. The
   superblock is not encrypted.

The digests are the same with and without the encryption, because they are made before it.

### 3.6 Images without a package

`ProsperoPackageBuilder.BuildInnerImage` writes a single PFS image: as it is, encrypted, or in a PFSC container. It starts with its superblock,
has a hash tree (SHA-256) and is encrypted in units of 4 KiB. Packages do not use this form, but the extractor can read it.

---

## 4. Fake-signed packages

A console accepts these packages when it runs [kstuff-ng](https://github.com/EchoStretch/kstuff-ng). The rules come from its source code
(`fpkg.c`, `fself.c` and `npdrm.c`, version 1.06).

### 4.1 Image

| Field | Value |
|---|---|
| First block `0x10`, `0x28`, `0x60` | `0x10000` |
| Superblock `0x00` | 2 |
| Superblock `0x1C` | `0x0D` |
| Superblock `0x20` | `0x10000` |
| Superblock `0x370` | The text `PPRPLAIN-NOAUTH!` instead of the seed |

With this text kstuff reads the image as it is. Everything else is the same as in an encrypted package. It refuses all others.

### 4.2 Programs

`Content/ProsperoFself.cs` makes signed programs (SELF) from ELF files, in the form of the publishing tools:

| Part | Content |
|---|---|
| Header, 32 bytes | `54 14 F5 EE`, version 16, type `0x10000101` |
| Entries, 32 bytes each | Two for every segment: its digests and its data |
| ELF header and program headers | As in the ELF file |
| Extended information, 64 bytes | Authority ID, program type 1 (fake-signed), versions, SHA-256 of the ELF file |
| Metadata | Zeros |
| Segments | 32 bytes for the digest of every 16 KiB, then the data |
| Version data | From the ELF file, behind the last segment |

kstuff looks at three values:

- The program type has to be 1.
- With an ABI version below 2 the program gets the rights of a PS4 program.
- The ELF type `0xFE18` is a library, all others are programs.

A program can also bring its own rights in the metadata. Programs of other tools often have another header or no version data. They start from a
folder, but not from a package, so the library brings them into this form. Their code stays the same.

### 4.3 License

`License/ProsperoLicenseFiles.cs` makes `license.dat` with 1,024 bytes:

| Offset | Content |
|---|---|
| `0x00` | `RIF\0`, version 1 |
| `0x20` | Content ID in a field of 48 bytes |
| `0x50` | `0x0200`: test license |
| `0x55` | Content type as in the container |
| `0x57` | 3 full version, 2 upgradable, 1 demo, 0 add-on |
| `0x260` | First half of the SHA-256 of the content ID field |
| `0x270` | 144 bytes, encrypted with AES-128-CBC: second half of the hash, 96 zeros, the key of the add-on, 16 zeros |
| `0x300` | Signature with RSA-2048 |

`license.info` has the content ID, the key and the content type once more. The publishing tools make both files for every application
except the ones with the type `free`, and for every add-on.

---

## 5. First block

`PKG/ProsperoFihBuilder.cs` fills it:

| Offset | Content |
|---|---|
| `0x00` | `7F 46 49 48` (`\x7FFIH`) |
| `0x05` | `0x00` for debugging and fake-signed packages, `0x80` for the store |
| `0x06` | Version 3 |
| `0x10` / `0x18` | Place (`0x10000`) and size of the image |
| `0x20` / `0x28` | Place and size of the superblock |
| `0x30`, `0x70`, `0xD0` | SHA3-256 of the superblock |
| `0x50` / `0x60` | Place of the superblock in the unpacked inner image, in blocks of the size at `0x60` |
| `0x58` | Place of the container |
| `0x90` / `0xA0` | Size of `pfs_image.dat` in blocks and in bytes |
| `0x94` | Entries of the block table: files with content, gaps, empty area and tables |
| `0x98` | The same with the files without content |
| `0x9C` | Content version, `01.002.003` is `0x01002003` |
| `0xA8` / `0xB0` | Size and SHA3-256 of the block table |
| `0xF0` | Number of files outside of `sce_sys` |
| `0xF4` | Number of gaps |
| `0xF8` | Parts of the PlayGo chunk: 2, or 1 for an image without data |
| `0xFC` | Number of files without content |

---

## 6. Installation data

A ZIP archive without compression, see `PKG/ProsperoSiArchive.cs`:

| File | Content |
|---|---|
| `common/etc/naps_meta_18.dat` | Places, sizes, hashes and checksums of every file and every block, encrypted with a fixed key |
| `common/etc/naps_meta_300.dat`, `301`, `302`, `308` | Place and size of the files and of the tables. All four are the same |
| `common/etc/pfsimage.xml` | A description of the package with all files and digests |
| `common/etc/playgo-chunk.dat` | The same file as in the container |
| `config/<content ID>/playgo-chunk.crc` | CRC-32C of every 64 KiB of the package up to the end of the container |

`PKG/ProsperoNapsMeta.cs` describes the records of `naps_meta_18.dat`. The record `i2ob` has the mark `0x80` in its last byte instead of
`0x40` when a byte in front of the block is free (see [3.3](#33-packed-blocks)).

---

## 7. How the library builds a package

1. **Read** `param.json`, the content ID and the passcode.
2. **Sign** all programs. The files on the disk are not changed.
3. **Sort** the files. Everything in `sce_sys` with a number in [2.3](#23-numbers) goes into the container, everything else into the image. Pictures
   get their DDS files. The license, `keystone` and `right.sprx` are added.
4. **Pack** the files and write them. Several blocks are packed at the same time, and each one is unpacked again to check it.
5. **Write** the tables of the inner image, the block table and the tables of the outer image.
6. **Create** the first block, the container with its hashes and signature, and the installation data.
7. **Check** the finished package: it is opened like every other one, and its list of files is compared with the source.

The package has a temporary name until the end, so a failed build leaves nothing behind.

---

## 8. Other files

### 8.1 PlayGo

| File | Content |
|---|---|
| `playgo-chunk.dat` | The only chunk with its two parts. The first one ends behind the first 64 KiB of the inner tables, the second one at the container |
| `playgo-hash-table.dat` | The sorted hashes of the paths of all files |
| `playgo-ficm.dat` | Two bytes with the chunk of every file |

### 8.2 Trophies and activities (UCP)

| Offset | Content |
|---|---|
| `0x00` | `0xB228C60A`, then version 1, size and number of files |
| `0x1C` | SHA-1 of the archive, made with zeros at this place |
| `0x60` | 64 bytes for each file: name (32), place (8), size (8) |

The files are sorted by name. Each one starts at a multiple of 16, with at least one free byte in front of it. The library corrects the hash of an
archive that was changed.

### 8.3 Network files

`npbind.dat` has 532 bytes and starts with `0xD294A018`. Its communication ID is in a list of values at `0x80`. `nptitle.dat` has 160 bytes,
starts with `NPTD` and has the title ID at `0x10`. Only the server of a publisher can make them, so they are checked and used as they are.

### 8.4 Keystone

`sce_sys/keystone` has 96 bytes: the text `keystone`, a version, and two hashes (HMAC-SHA256), one of the passcode and one of everything in front
of it. The console connects saved games with it.

---

## 9. License files

The license of a disc (`license/rif`) has one record of 1,024 bytes for every title on it:

| Offset | Content |
|---|---|
| `0x00` | `RIF\0` |
| `0x04` | Version 2 |
| `0x14` | `QPaC` |
| `0x18` | End of the license, `0x7FFFFFFFFFFFFFFF` for none |
| `0x20` | Content ID |
| `0x240` | 448 bytes that only one console can decrypt |

`License/ProsperoRif.cs` reads and writes these files.

---

## 10. Split packages and disc backups

**Split packages.** `name_0.pkg`, `name_1.pkg` ... are the first block and the image, `name_sc.pkg` is the container with the installation data.
Joined in this order they are the complete package.

**Discs.** The folder `app/PPSA00000` of a disc has the parts `app_0.pkg` and `app_sc.pkg`, the list `app.json` and the checksums `app.crc`.
Joined, the parts are a package without installation data.

| Value in `app.json` | Meaning |
|---|---|
| `numberOfSplitFiles`, `originalFileSize` | Number of the parts and size of the package |
| `packageDigest` | The seal of the container at `0xFE0`, not a hash of the file |
| `pieces` | For every part: `url` with the file name, `fileOffset`, `fileSize`, `discNumber` (the first disc has 0) |
| `playgoChunkCrcUrl`, `playgoChunkCrcHashValue` | Name and SHA-256 of `app.crc` |

`app.crc` has a CRC-32C for every 64 KiB of the package, like `playgo-chunk.crc` in the installation data.

---

## 11. Names

| Name | Meaning |
|---|---|
| CNT, SC | The container |
| FIH | The first block |
| PFS | The file system of the image |
| PFSC | A container for packed images |
| EKPFS | The key that the keys of an image come from |
| SI | The installation data |
| SELF, fSELF | A signed program, a fake-signed program |
| RIF | A license |
