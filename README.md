# LibProsperoPkg

A .NET library for PS5 packages. It builds, reads, checks and extracts them, and it needs no other program for this.

Use [PS Multi Tools](https://github.com/SvenGDK/PS-Multi-Tools) if you want to build packages without writing code. It works with this library.

---

## What it can do

| Task | What you get |
|---|---|
| Build a package | A folder, a GP5 project or a list of files becomes a fake-signed package (fPKG). All programs in it are signed, the source files are only read |
| Convert a backup | A dump becomes a package. Encrypted programs are replaced by their readable copies |
| Extract a package | The files of the application and the system files. Works with packages of this library and of the publishing tools |
| Read a package | Its details, its files and single entries, without extracting it |
| Check a package or a folder | Whether kstuff accepts a package, whether the file is damaged, and whether the programs of an application can start |
| Merge a split package | The parts `_0`, `_1` ... and `_sc` become one package again |
| Open a disc backup | The parts in `app.json` are read like one package, checked with `app.crc` and joined |
| Work with single files | `param.json`, GP5 projects, trophy archives (UCP), licenses, programs (ELF and SELF), textures (BC7) |

The files are packed in the same way as by the publishing tools and have the same places in the package. The size of a package does
not matter for the memory.

---

## What the console needs

The packages are for consoles that run [kstuff-ng](https://github.com/EchoStretch/kstuff-ng). It accepts a package because of three
things:

- The programs are fake-signed.
- The image with the files is not encrypted and has the mark of fake-signed packages.
- The license is a test license.

The library takes care of all three. There is no option for it.

---

## Requirements

- .NET 10 SDK or newer
- Windows, Linux or macOS. FreeBSD runs it in its Linux layer

## Building

```bash
cd LibProsperoPKG/src/LibProsperoPkg
dotnet build -c Release
```

This creates `LibProsperoPkg.dll`. The library can also be built for programs in C and other languages, see
[Library for C](docs/api-overview.md#library-for-c).

---

## First package

```csharp
using LibProsperoPkg;

var result = ProsperoPackageBuilder.Build(new ProsperoBuildOptions
{
    SourceFolder = "/games/MyApp",      // has eboot.bin and sce_sys/param.json
    OutputFolder = "/packages",
}, Console.WriteLine);

Console.WriteLine(result.OutputPath);
foreach (string warning in result.Warnings)
    Console.WriteLine($"Warning: {warning}");
```

The content ID and the version come from `param.json`.

### From a GP5 project

```csharp
var options = ProsperoBuildOptions.FromProject("/projects/MyApp.gp5");
options.OutputPath = "/packages/MyApp.pkg";
ProsperoPackageBuilder.Build(options);
```

### From a dump

```csharp
var result = ProsperoBackupConverter.Convert(new ProsperoBackupConversionOptions
{
    BackupFolder = "/dumps/PPSA00000-app0",
    OutputFolder = "/packages",
});
```

### Extracting

```csharp
using LibProsperoPkg.PKG;

ProsperoPackageExtractor.Extract("/packages/MyApp.pkg", "/extracted", passcode: new string('0', 32));
```

[Getting started](docs/getting-started.md) has more examples.

---

## Documentation

| Page | Content |
|---|---|
| [Getting started](docs/getting-started.md) | Setup, building, converting, reading and extracting |
| [API overview](docs/api-overview.md) | All classes by namespace, and the functions for C |
| [Functions and limits](docs/implementation-status.md) | What each part does, and what is not possible |
| [Package format](docs/ps5-pkg-format.md) | How a PS5 package is built, with all offsets |
| [Changes in 3.0.0](docs/changes-in-3.0.0.md) | What is new, and what to change in programs for older versions |

---

## License

LibProsperoPkg has the GNU General Public License v3.0 or later (GPL-3.0-or-later), see [LICENSE](LICENSE). [NOTICE](NOTICE) names the
projects whose code it uses.
