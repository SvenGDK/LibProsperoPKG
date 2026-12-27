# Functions and limits

## Building packages

| Function | Notes |
|---|---|
| Sources | A folder, a GP5 project, or a list of files (`ProsperoSourceTree`). They are only read. Files and folders can be links to another place |
| Kinds | Applications, homebrew, add-ons with and without data, shortcuts that open an address |
| Programs | All programs are fake-signed on their way into the package: `eboot.bin`, `*.prx`, `*.sprx`, `*.elf`, and programs with other names. Programs that another tool has signed get the form of the publishing tools. Signed libraries in the folder `fakelib` stay as they are |
| License | `license.dat` and `license.info` for the full version, for demos and for add-ons. Add-ons can have a key |
| Files | Packed with Kraken in blocks of 256 KiB, with the same result as the publishing tools. Files with the same content are stored once |
| Pictures | `icon0`, `pic0`, `pic1` and `pic2` get their DDS files (BC7), also the ones for single languages. A DDS file in the folder is used as it is |
| `param.json` | A small one is created when the folder has none. Missing system versions become 2.00 |
| `keystone`, `right.sprx` | Created for applications. A `keystone` in the folder is kept, because saved games belong to it |
| Size | Up to 202 GiB, the limit of the format. Data is read and written block by block |
| Check | The finished package is opened again and compared with the source before it gets its name |

`ProsperoBackupConverter` does the same for a dump and takes the readable programs from its folder `decrypted`.

### Files that stay out of a package

| File | Reason |
|---|---|
| `license.dat`, `license.info` | A license of the store works on one console only. The package gets its own |
| `imagedigs.dat`, `playgo-*.dat`, `sce_suppl` | They describe one certain package |
| `sce_sys/about` | Every package gets the library of the publishing tools |
| `disc_info.dat`, `pfs-version.dat`, `ext_info.dat`, `param.sfo` | A console writes them, or they belong to the PS4 |
| `*.gp4`, `*.gp5`, `*.esbak` | Projects and copies of programs |

The log names each of them.

## Reading packages

| Function | Class |
|---|---|
| Headers and entries of every package, also from the store | `ProsperoPkgReader` |
| Files of a package, one by one or all | `ProsperoPackageReader`, `ProsperoPackageExtractor` |
| Structure of a package, its license, and damaged files | `ProsperoPkgValidator` |
| Split packages `_0`, `_1` ... `_sc` | `ProsperoPkgMerger` |
| Disc backups with `app.json` | `ProsperoDiscBackup` |
| Block table `naps_pkg_layout.dat` | `ProsperoNapsLayout` |

## Single files

| File | Class |
|---|---|
| `param.json`, `manifest.json` | `ProsperoParam`, `ProsperoManifest`. Unknown values and the order of all values are kept |
| `*.gp5` | `Gp5Project`, `Gp5Creator`. Unknown settings are kept |
| Trophies and activities (`*.ucp`) | `ProsperoUcp` reads, creates, checks and repairs them |
| Programs (ELF, SELF) | `ProsperoFself`, `ProsperoElfHeader`, `ProsperoLaunchReadiness` |
| `*.auth_info` | `ProsperoSelfAuthInfo` |
| Licenses (`rif`, `license.dat`) | `ProsperoRif`, `ProsperoRifSet`, `ProsperoLicenseFiles` |
| `npbind.dat`, `nptitle.dat` | `ProsperoSystemFiles` checks them |
| Pictures (`*.dds`) | `ProsperoDdsEncoder` |
| PFS images and PFSC containers without a package | `ProsperoPfsImage`, `ProsperoPfsLayout`, `ProsperoPfsc`, `ProsperoCompressedPfsImage` |

## Limits

- The rules for packages come from the source code of kstuff-ng 1.06, and packages were compared with ones of the publishing tools 1.21.
  Tests on consoles are still open.
- Packages for the store cannot be built. Only Sony has the keys for them.
- The files in packages from the store cannot be extracted without the image key of their license. The key is not in the package. Without it
  nothing tells whether the image is damaged. Backups of discs have a list of checksums for it.
- All files of a package are in one PlayGo chunk, so a game starts after the complete installation.
- Update packages and packages for discs cannot be built.
- `param.json` of a dump keeps its `versionFileUri`. The console can look for updates there.
- Names can only have printable ASCII characters. Names that differ only in upper and lower case cannot be in one package.
- Packages of version 2.6.0 have mistakes in their block table. The extractor reads the files whose data is certain and names the others.
  Packages of version 2.5.0 cannot be read, because their table does not say how the data is packed.
