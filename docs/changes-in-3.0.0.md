# Changes in 3.0.0

kstuff-ng refuses packages of version 2.6.0 and older: their image is encrypted, their tables are wrong, and they have no license.
Build them again with this version.

## New

- All packages are fake-signed for consoles with kstuff-ng. Programs, image and license have the form it needs. See
  [Fake-signed packages](ps5-pkg-format.md#4-fake-signed-packages).
- The packer gives the same data as the publishing tools.
- Files with the same content are stored once.
- `ProsperoBuildOptions` has `Files`, `OutputPath`, `Compress` and `EntitlementKey`.
- `ProsperoBuildOptions.FromProject` and `Gp5Project.ListFiles` build a package from a GP5 project. Masks, virtual folders and relative
  paths work as in the publishing tools.
- `ProsperoPackageReader` opens a package and reads single files and entries.
- `Build`, `Convert` and `Extract` report their progress and can be stopped.
- `ProsperoPkgValidator` tells whether kstuff accepts the image and the license, and it notices files that are cut off. `VerifyChecksums`
  finds damaged downloads and copies.
- `ProsperoLaunchReadiness` also checks the programs in a package and the files of a project.
- `ProsperoDiscBackup` names all damaged parts, and it checks a backup while it joins it.
- `ProsperoFself.Renew` gives a program that another tool has signed the form of the publishing tools.
- `ProsperoLicenseFiles` creates and checks the license of a package.

## Corrected

- `ProsperoDiscBackup.VerifyPackageDigest` said "wrong" for every real disc. The digest in `app.json` is the seal of the container and not the
  SHA-256 of the file.
- FreeBSD: files can be written into existing folders directly below the root, for example `/tmp`.

## Changed behavior

- The source folder is only read. Earlier versions signed the programs in it and restored them afterwards.
- An empty `ContentId` or `Version` means the one in `param.json`.
- The package always has a license for the full version, so `applicationDrmType` of an application with a program becomes `standard`.
  Demos stay demos. With `upgradable` the trial version would start.
- `param.json` gets `requiredSystemSoftwareVersion` and `sdkVersion` 2.00 when they are missing or zero.
- The extractor also writes the system files of the container. Set `ExtractSystemFiles` to `false` for the old behavior.
- Dumps with encrypted programs and without readable copies give a warning for each program.

## Programs for older versions

| Removed | Use instead |
|---|---|
| `ProsperoHomebrewPackager` | `ProsperoPackageBuilder.Build`. It does the same for every folder |
| `ProsperoBuildOptions.FakeSignSelfModules`, `LicenseFree`, `ApplicationDrmType` | Nothing. All programs are always signed, and `applicationDrmType` follows from the application type |
| `ProsperoDebugLicense`, `ProsperoBuildResult.DebugLicense`, `ProsperoBackupConversionResult.DebugLicense` | `ProsperoLicenseFiles` for the license, `ProsperoPfsKeys` for the keys of an image |
| `ProsperoBackupConversionOptions.StagingFolder`, `KeepStaging`, `UseEmbeddedRightSprx` | Nothing. The converter needs no copy of the backup, and every package gets the same `right.sprx` |
| `ProsperoEntitlementKey.ResolveMode` and `Validate`, `ProsperoKeyMode` | `ProsperoEntitlementKey.ParseHex`. The key belongs to an add-on and does not replace the passcode |
| `ProsperoDrmType.Freemium` | `ProsperoDrmType.Upgradable` and `ProsperoDrmType.Demo`. The publishing tools refuse the value `freemium` |
| `Gp5Project.Folders`, `Gp5File.SourcePath`, `Gp5Dir.SourcePath` | `Gp5Project.EmptyDirs`, and `SourcePath` of `Gp5Entry`, the base of files and folders |
| `ProsperoPs5InnerImage...`, `ProsperoOuterPfs...`, `Naps...`, `ProsperoFihBuilder`, `ProsperoPfsImageXmlOptions` | `ProsperoPackageBuilder` for packages, `ProsperoNapsLayout.Parse` for the block table. The other parts of a package are not public any more |
| `ProsperoImageDigests.Compute...` | `ContentDigest`, `HeaderDigest` and `GroupDigest`. All other digests are a plain SHA3-256 |
| `ProsperoDiscBackup.ComputePackageDigest(progress)`, `VerifyPackageDigest(progress)` | The same functions without `progress`. They only read the container. `FindDamagedChunks(progress)` checks the complete package |
| `OffsetStream`, `SubStream`, `WriterBase`, `MersenneTwister`, the hash functions of `Crypto` except `Sha3_256` | The classes of .NET |

### Library for C

`LPP_ABI_VERSION` is 8. `lpp_build_options` has another layout and needs its exact size in `struct_size`. `lpp_package_homebrew` and the
constants `LPP_INNER_*` are gone. Some numbers of `LPP_ENTRY_*` were wrong and are correct now. Compile programs again with the new
header.
