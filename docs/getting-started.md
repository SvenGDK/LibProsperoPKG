# Getting started

## Setup

Install the [.NET 10 SDK](https://dotnet.microsoft.com/download) or a newer one. Then build the library:

```bash
cd LibProsperoPKG/src/LibProsperoPkg
dotnet build -c Release
```

`LibProsperoPkg.dll` is in `bin/Release/net10.0`. Add it to your project, or add the project itself:

```xml
<ItemGroup>
  <ProjectReference Include="..\LibProsperoPKG\src\LibProsperoPkg\LibProsperoPkg.csproj" />
</ItemGroup>
```

## The folder of an application

| File | Needed | Notes |
|---|---|---|
| `eboot.bin` | Yes | The program. A plain ELF file or a readable SELF file. A shortcut with `deeplinkUri` in `param.json` needs none |
| `sce_sys/param.json` | Yes | The library can create a small one, see below |
| `sce_sys/icon0.png` | No | 512 x 512 pixels |
| `sce_sys/pic0.png`, `pic1.png`, `pic2.png` | No | 3840 x 2160 pixels |
| Everything else | No | Keeps its place in the package |

The names can have letters without accents, digits and the usual signs. Two names that differ only in upper and lower case cannot be in one
package.

## Building a package

```csharp
using LibProsperoPkg;

var options = new ProsperoBuildOptions
{
    SourceFolder = "/games/MyApp",
    OutputFolder = "/packages",
};
ProsperoBuildResult result = ProsperoPackageBuilder.Build(options, Console.WriteLine);
Console.WriteLine(result.OutputPath);
```

The library signs all programs on their way into the package. The files in the folder stay as they are. `result.Warnings` names everything
that you should know, for example an encrypted program that cannot start.

| Option | Meaning |
|---|---|
| `Mode` | `Application`, `Homebrew`, `AdditionalContentData` or `AdditionalContentNoData` |
| `OutputFolder` | The folder for the package. Its name comes from the content ID and the version |
| `OutputPath` | The complete path of the package, instead of `OutputFolder` |
| `ContentId`, `Version` | Empty for the ones in `param.json` |
| `Passcode` | 32 characters. It encrypts the network files and the license. 32 zeros are usual |
| `Compress` | `false` builds faster and gives a larger package |
| `EntitlementKey` | The key of an add-on, when its game asks for one |
| `Title`, `TitleId`, `ApplicationType` | Only for a new `param.json` |

### Without param.json

```csharp
var options = new ProsperoBuildOptions
{
    SourceFolder = "/games/MyApp",
    OutputFolder = "/packages",
    ContentId    = "UP9000-PPSA99099_00-PROSPERO00000000",
    Title        = "My App",
    Version      = "01.00",
};
```

The package gets a small `param.json` with these values. The source folder does not get one.

### Progress and stopping

```csharp
using var stop = new CancellationTokenSource();
var progress = new Progress<double>(part => Console.Write($"\r{part:P0}"));
ProsperoPackageBuilder.Build(options, logger: null, progress, stop.Token);
```

A build that was stopped leaves nothing behind.

## Building from a GP5 project

```csharp
var options = ProsperoBuildOptions.FromProject("/projects/MyApp.gp5");
options.OutputFolder = "/packages";
ProsperoPackageBuilder.Build(options);
```

The passcode, the kind of the package and the key of an add-on come from the project. All files are in one chunk, also when the project has
several.

A new project for a folder:

```csharp
using LibProsperoPkg.GP5;

Gp5Project project = Gp5Creator.FromFolder("/games/MyApp");
Gp5Project.WriteTo(project, "/projects/MyApp.gp5");
```

## Converting a dump

Many dumps have their programs twice: encrypted at their place, and readable in the folder `decrypted`. The converter takes the readable ones.

```csharp
var result = ProsperoBackupConverter.Convert(new ProsperoBackupConversionOptions
{
    BackupFolder = "/dumps/PPSA00000-app0",
    OutputFolder = "/packages",
});
Console.WriteLine($"{result.SubstitutedModules.Count} programs were replaced.");
foreach (string program in result.UnresolvedModules)
    Console.WriteLine($"{program} is encrypted and has no readable copy.");
```

Programs that are fake-signed already keep their code, because it can have patches. The dump itself is only read.

## Extracting a package

```csharp
using LibProsperoPkg.PKG;

ProsperoPackageExtractionInfo info = ProsperoPackageExtractor.Inspect("/packages/MyApp.pkg");
if (!info.RequiresSuppliedKey)
{
    ProsperoPackageManifest manifest = ProsperoPackageExtractor.Extract("/packages/MyApp.pkg", "/extracted", new string('0', 32));
    Console.WriteLine($"{manifest.ExtractedFileCount} files");
}
```

| Package | What you need |
|---|---|
| Fake-signed | Nothing. The passcode is only for the network files and the license |
| Of the publishing tools | The passcode |
| Of the store | The image key of its license. It is not in the package, and nobody can calculate it. `ProsperoExtractionKey.FromEkpfs` takes it |

## Reading a package

`ProsperoPkgReader` reads the headers, also of packages from the store:

```csharp
ProsperoPkg package = ProsperoPkgReader.Read("/packages/MyApp.pkg");
Console.WriteLine($"{package.Type} {package.Header?.ContentId}, {package.Entries.Count} entries");
```

`ProsperoPackageReader` also opens the files:

```csharp
using var package = ProsperoPackageReader.Open("/packages/MyApp.pkg", ProsperoExtractionKey.FromPasscode(new string('0', 32)));
foreach (var file in package.Files)
    Console.WriteLine($"{file.RelativePath} {file.Size:N0}");
using var target = File.Create("/extracted/eboot.bin");
package.CopyTo("eboot.bin", target);
```

## Checking

```csharp
using LibProsperoPkg.Content;

// Has the package the right structure?
ProsperoAcceptanceReport report = ProsperoPkgValidator.Validate("/packages/MyApp.pkg");
foreach (var check in report.Checks)
    Console.WriteLine($"{check.Status}: {check.Name}. {check.Detail}");

// Is the file damaged? This reads the complete package.
Console.WriteLine(ProsperoPkgValidator.VerifyChecksums("/packages/MyApp.pkg").Accepted);

// Can the programs of an application start?
ProsperoLaunchReadinessReport ready = ProsperoLaunchReadiness.InspectAppRoot("/games/MyApp");
foreach (string issue in ready.Issues)
    Console.WriteLine(issue);

// The same for the programs in a package.
using ProsperoPackageReader package = ProsperoPackageReader.Open("/packages/MyApp.pkg", ProsperoExtractionKey.None);
Console.WriteLine(ProsperoLaunchReadiness.InspectPackage(package).IsLaunchReady);
```

## Split packages and disc backups

```csharp
using LibProsperoPkg.DiscBackup;

// name_0.pkg, name_1.pkg ... and name_sc.pkg
ProsperoPkgMerger.MergeDirectory("/downloads", "/packages");

// app.json, app.crc, app_0.pkg and app_sc.pkg. Every part is checked on the way.
ProsperoDiscBackup backup = ProsperoDiscBackup.Open("/backups/disc");
backup.ReassembleTo("/packages/disc.pkg");
```

## IDs

| Value | Form | Check |
|---|---|---|
| Content ID | 36 characters: `UP9000-PPSA00000_00-PROSPERO00000000` | `ProsperoPackageBuilder.IsValidContentId` |
| Title ID | 9 characters: `PPSA00000` | `ProsperoPackageBuilder.IsValidTitleId` |
| Passcode | 32 letters, digits, `-` and `_` | |

`ProsperoPackageBuilder.ComposeContentId(publisher, titleId, label)` creates a content ID.
