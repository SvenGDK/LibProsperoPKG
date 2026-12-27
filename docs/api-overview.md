# API overview

The most important classes, sorted by namespace. Every public class and function has a description in the code, which your editor shows.

---

## `LibProsperoPkg`

### `ProsperoPackageBuilder`

| Function | Purpose |
|---|---|
| `Build(options, logger, progress, cancellationToken)` | Builds a package and returns a `ProsperoBuildResult` |
| `FakeSignModulesInPlace(folder, options, log)` | Signs the programs in a folder, for applications that start from a folder. Packages do not need it |
| `CompareContainers(first, second)` | Lists the differences between the containers of two packages |
| `BuildInnerPfsLayout`, `BuildInnerImage`, `EncryptPfsImage` | Create a single PFS image without a package |
| `IsValidContentId`, `IsValidTitleId`, `ComposeContentId` | Check and create IDs |

| Class | Content |
|---|---|
| `ProsperoBuildOptions` | `Mode`, `OutputFormat`, `SourceFolder`, `Files`, `OutputFolder`, `OutputPath`, `Compress`, `ContentId`, `Passcode`, `Title`, `TitleId`, `Version`, `GenerateParamJsonIfMissing`, `ApplicationType`, `ContentBadgeType`, `FselfOptions`, `EntitlementKey`. `FromProject(path)` reads them from a GP5 project |
| `ProsperoBuildResult` | `OutputPath` and `Warnings` |
| `ProsperoPackageMode` | `Application`, `Homebrew`, `AdditionalContentData`, `AdditionalContentNoData` |
| `ProsperoOutputFormat` | `DebugImage` is a complete package. `MetadataContainer` is only for tools, a console cannot install it |
| `ProsperoApplicationType` | The type for a new `param.json`. Everything except `DemoApp` is a full version |

### `ProsperoBackupConverter`

| Function | Purpose |
|---|---|
| `Convert(options, logger, progress, cancellationToken)` | Builds a package from a dump and returns a `ProsperoBackupConversionResult` |

| Class | Content |
|---|---|
| `ProsperoBackupConversionOptions` | `BackupFolder`, `OutputFolder`, `DecryptedSubfolder` (`decrypted`), `ContentId`, `Passcode`, `Version`, `FselfOptions` |
| `ProsperoBackupConversionResult` | `OutputPath`, `SubstitutedModules` (replaced programs), `PlaintextModules` (programs that were readable), `UnresolvedModules` (encrypted programs without a copy), `Warnings`, `LaunchReadiness` |

---

## `LibProsperoPkg.PKG`

### Reading and extracting

| Class | Purpose |
|---|---|
| `ProsperoPkgReader` | `Read(path)` gives the headers and entries as `ProsperoPkg`. `DetectType(path)` tells what a file is. `ReadEntry(...)` reads and decrypts one entry |
| `ProsperoPackageReader` | Opens a package with its files: `Open(path, key)`, `Files`, `EmptyFolders`, `CopyTo(path, stream)`, `ReadStart(path, length)`, `Extract(folder, paths)`, `ReadEntry(entry)` |
| `ProsperoPackageExtractor` | `Extract(...)` writes all files into a folder. `Inspect(path)` tells what is needed for it. `ListFiles(path, key)` only lists them |
| `ProsperoExtractionKey` | `FromPasscode(passcode)`, `FromPasscode(contentId, passcode)`, `FromEkpfs(key)` for an image key with 32 bytes, `None` |
| `ProsperoExtractionOptions` | `ExtractSystemFiles` (on), `ExtractOuterMetadata`, `OuterMetadataSubdirectory`, `IncludeNestedImageRaw` |
| `ProsperoPkgValidator` | `Validate(path, expectedContentId)` checks the headers, `param.json` and the license. `VerifyChecksums(path)` reads everything and finds damaged files. Both return a list of checks as `ProsperoAcceptanceReport` |
| `ProsperoPkgMerger` | `MergeDirectory(...)`, `Merge(...)` and `Validate(...)` for split packages |
| `ProsperoNapsLayout` | `Parse(data)` reads the block table `naps_pkg_layout.dat` |

`ProsperoPkg` has `Type`, `Header`, `Entries`, `Fih` (the first block), `Length`, `ContainerOffset`, `ContainerEnd` and `HasPlainImage`, which
is true for fake-signed packages.

### Building

| Class | Purpose |
|---|---|
| `ProsperoSourceTree`, `ProsperoSourceFile` | The files for a package. `Read(folder)` lists a folder. `With`, `Without` and `Change` return a changed list, the files on the disk stay as they are |
| `ProsperoPkgBuilder` | Builds a container for tools. Use `ProsperoPackageBuilder` for packages |
| `ProsperoPkgSigner` | Signature of the container, and the keys that come from content ID and passcode |
| `ProsperoCnt`, `ProsperoCntWriter`, `ProsperoCntEntryNames` | The container: its header, its entries and their names |
| `ProsperoImageDigests` | The digests of the container that cover several parts of it |
| `ProsperoSiArchive` | `WriteZip(files)` writes an archive like the one with the installation data |
| `ProsperoSystemFiles` | Checks `npbind.dat`, `nptitle.dat`, `license.dat` and `license.info` |
| `ProsperoDdsEncoder`, `ProsperoPngDecoder` | PNG pictures and BC7 textures |

A list of files that differs from the folder:

```csharp
var files = ProsperoSourceTree.Read("/games/MyApp")
    .Without("debug")
    .With(new ProsperoSourceFile("data/settings.ini", "/other/settings.ini"));
ProsperoPackageBuilder.Build(new ProsperoBuildOptions { Files = files, OutputFolder = "/packages" });
```

---

## `LibProsperoPkg.GP5`

| Class | Purpose |
|---|---|
| `Gp5Project` | `ReadFrom` and `WriteTo` for a file or stream, `Create(type, passcode)`, `ListFiles(projectFolder)` with all files that belong into the package |
| `Gp5Creator` | `FromFolder(...)` makes a project that names the folder. `FromFolderExplicit(...)` names every file |
| `Gp5Volume`, `Gp5Package`, `Gp5ChunkInfo` | Kind, passcode, key, chunks and scenarios |
| `Gp5RootDir`, `Gp5Dir`, `Gp5File`, `Gp5EmptyDir`, `Gp5GlobalExclude` | Folders, files and masks |

`Gp5Project.Layout` tells which of the two forms a project has: `Normal` with a `rootdir`, `Flat` with a list of files. Settings that the
library does not know stay in the file.

---

## `LibProsperoPkg.Content`

| Class | Purpose |
|---|---|
| `ProsperoFself` | `MakeFself(elf, options)` signs a program. `Renew(program, options)` brings a signed one into the form a package needs. `Parse`, `Validate`, `IsSelf`, `IsElf` |
| `FselfOptions` | `AppVersion`, `FirmwareVersion`, `AuthorityId`, `NormalizeHeader`. The usual values are right for applications |
| `ProsperoElfHeader` | Reads the header of an ELF file. `NormalizeForModule` corrects the one of a homebrew program |
| `ProsperoLaunchReadiness` | `InspectAppRoot(folder)`, `InspectFiles(name, files)` and `InspectPackage(package)` list everything that keeps an application from starting. `InspectModule(path, data)` checks one program |
| `ProsperoSelfAuthInfo` | Reads and writes `*.auth_info` files |
| `ProsperoUcp` | Trophy archives: `Read`, `Build`, `BuildFromDirectory`, `Validate`, `VerifyDigest`, `WithRepairedDigest` |

---

## `LibProsperoPkg.License`

| Class | Purpose |
|---|---|
| `ProsperoLicenseFiles` | `CreateLicense` and `CreateInfo` for the license of a package. `IsTestLicense` checks one like kstuff |
| `ProsperoEntitlementKey` | The key of an add-on with 16 bytes: `ParseHex`, `ToHex`, `FromBytes` |
| `ProsperoRif`, `ProsperoRifSet` | License files with one or several records |

---

## `LibProsperoPkg.Metadata`

| Class | Purpose |
|---|---|
| `ProsperoParam` | `param.json`: `Load`, `Parse`, `CreateDefault`, `Save`, `ToJson` and a property for every known value |
| `ProsperoManifest` | `manifest.json` of applications with a web interface |
| `ProsperoDrmTypes`, `ProsperoIntentTypes`, `ProsperoParamLanguages`, `ProsperoParamCountries` | The possible values |

---

## `LibProsperoPkg.DiscBackup`

| Class | Purpose |
|---|---|
| `ProsperoDiscBackup` | `Open(path)`, `PiecePaths`, `ReadPackage`, `OpenPackageStream`, `ReassembleTo` (checks every part on the way), `FindDamagedChunks`, `LocateChunk`, `VerifyChunkCrcs`, `VerifyPackageDigest`, `VerifyChunkCrcHash`, `ExtractEntry` |
| `ProsperoDiscBackupManifest` | `app.json` |
| `ProsperoPlaygoChunkCrc` | `app.crc` |
| `ProsperoConcatStream` | Several files as one stream |

---

## `LibProsperoPkg.NpDrm`

`ProsperoNpDrmContentInfo.Read(path)` tells what a package is for the console: content ID, title ID, license type, content type, and
whether it is an update.

---

## `LibProsperoPkg.PlayGo`

`ProsperoPlayGo` creates the files that describe the parts of an installation: `BuildChunkDat`, `BuildHashTable`, `BuildFicm`,
`BuildChunkCrc`. `GetRightSprx` returns the library that every application has.

---

## `LibProsperoPkg.PFS` and `LibProsperoPkg.PFS.Compression`

These classes work with images that are not in a package. A package has another form, see
[Package format](ps5-pkg-format.md#3-the-image).

| Class | Purpose |
|---|---|
| `ProsperoPfsLayout` | Makes an image from a folder |
| `ProsperoPfsImage` | Encrypts and decrypts an image: `Encrypt`, `Decrypt`, `EncryptInPlace`, `DecryptInPlace`, `IsEncrypted`, `Inspect` |
| `ProsperoPfsReader`, `ProsperoPfsExtractor` | Read an image and extract its files |
| `ProsperoPfsKeys` | The keys of an image |
| `ProsperoPfsc`, `ProsperoPfscEncoder`, `ProsperoPfscReader` | PFSC containers with zlib |
| `ProsperoCompressedPfsImage`, `ProsperoCompressedPfsFile`, `ProsperoCompressedPfsFileWriter` | PFSC containers with Kraken (version 3) |
| `ProsperoPfsShuffle` | The orders of bytes that a block can have before it is packed |

---

## `LibProsperoPkg.Util`

Small helpers for the other classes: `Crypto`, `XtsBlockTransform` (AES-XTS), `ProsperoCrc32C`, and readers for files in memory.

---

## Library for C

The library can be built as `libprosperopkg.so` or `libprosperopkg.dylib` with the header `libprosperopkg.h`. Programs that use it need
no .NET. The workflows in `.github/workflows` build it for Linux and macOS.

| Function | Purpose |
|---|---|
| `lpp_version`, `lpp_abi_version` | Version of the library and of its functions (`LPP_ABI_VERSION`) |
| `lpp_last_error` | The last error message of the thread |
| `lpp_keys_available` | 1 when the library has its keys |
| **Building** | |
| `lpp_build_package`, `lpp_build_package_ex` | Build a package from a folder. The second one takes `lpp_build_options` |
| `lpp_convert_backup`, `lpp_convert_backup_ex` | Build a package from a dump |
| `lpp_create_gp5`, `lpp_create_param_json` | Create a project or a `param.json` |
| `lpp_is_valid_content_id`, `lpp_is_valid_title_id`, `lpp_compose_content_id` | Check and create IDs |
| `lpp_application_type_name`, `lpp_parse_application_type`, `lpp_application_drm_type` | Names and values of the application types |
| **Reading** | |
| `lpp_detect_package_type`, `lpp_read_package_summary`, `lpp_inspect_package` | What a package is, and what its extraction needs |
| `lpp_package_entry_count`, `lpp_read_package_entry` | Entries of the container |
| `lpp_list_package_files`, `lpp_extract_package` | List and extract the files with a passcode |
| `lpp_list_package_files_ekpfs`, `lpp_extract_package_ekpfs` | The same with an image key |
| `lpp_validate_package`, `lpp_validate_package_report` | Check the headers, `param.json` and the license |
| `lpp_verify_package`, `lpp_verify_package_report` | Compare a complete package with its own checksums |
| `lpp_compare_containers` | List the differences between two containers |
| `lpp_read_npdrm_content_info` | What a package is for the console |
| `lpp_merge_split_package_dir` | Merge split packages |
| `lpp_disc_backup_reassemble`, `lpp_disc_backup_verify`, `lpp_disc_backup_content_info`, `lpp_disc_backup_verify_chunk_crcs` | Disc backups |
| **Programs** | |
| `lpp_make_fself`, `lpp_make_fself_ex`, `lpp_make_fself_file`, `lpp_fake_sign_folder` | Sign programs |
| `lpp_is_self`, `lpp_is_elf`, `lpp_read_self_info`, `lpp_read_elf_header`, `lpp_normalize_elf_module` | Read and correct programs |
| `lpp_inspect_launch_readiness`, `lpp_launch_readiness_issues` | What keeps an application from starting |
| `lpp_read_auth_info`, `lpp_write_auth_info` | `*.auth_info` files |
| **Other files** | |
| `lpp_rif_record_count`, `lpp_read_rif_content_id`, `lpp_read_rif_summary`, `lpp_rif_create`, `lpp_entitlement_key_validate` | Licenses |
| `lpp_is_ucp`, `lpp_ucp_validate_file`, `lpp_ucp_verify_digest_file`, `lpp_ucp_build_from_directory`, `lpp_ucp_repair_digest_file` | Trophy archives |
| `lpp_encode_png_to_dds`, `lpp_build_playgo_chunk_dat` | Textures and PlayGo data |
| `lpp_build_pfs_layout`, `lpp_build_inner_image`, `lpp_encrypt_pfs_image`, `lpp_decrypt_pfs_image`, `lpp_pfs_image_is_encrypted`, `lpp_pack_pfs_image`, `lpp_unpack_pfs_image`, `lpp_derive_image_key` | Images without a package |

Rules for all functions:

- Text is UTF-8.
- Functions that return text give the number of written bytes. When the buffer is too small they return the needed size as a negative
  number. The size includes the zero at the end.
- All others return 0 or a positive number, and a negative one after an error. `lpp_last_error` has the message.
- Set `struct_size` of a struct to its size before you use it. `lpp_build_options` needs the exact size.

```c
#include "libprosperopkg.h"
#include <stdio.h>

int main(void)
{
    char path[1024], error[1024];
    lpp_build_options options = { 0 };
    options.struct_size = sizeof(options);
    options.output_format = LPP_OUTPUT_DEBUG_IMAGE;
    options.content_badge_type = -1;
    options.source_folder = "/games/MyApp";
    options.output_folder = "/packages";
    if (lpp_build_package_ex(&options, path, sizeof(path)) == 0)
        printf("%s\n", path);
    else if (lpp_last_error(error, sizeof(error)) > 0)
        printf("%s\n", error);
    return 0;
}
```
