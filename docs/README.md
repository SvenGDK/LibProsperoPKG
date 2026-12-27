# Documentation of LibProsperoPkg

| Page | Content |
|---|---|
| [Getting started](getting-started.md) | Setup, building, converting, reading and extracting |
| [API overview](api-overview.md) | All classes by namespace, and the functions for C |
| [Functions and limits](implementation-status.md) | What each part does, and what is not possible |
| [Package format](ps5-pkg-format.md) | How a PS5 package is built, with all offsets |
| [Changes in 3.0.0](changes-in-3.0.0.md) | What is new, and what to change in programs for older versions |

## How a package is built

```
folder, GP5 project or list of files
        |
        v   sign all programs
        |
        v   sort the files: container (param.json, pictures, trophies) or image (everything else)
        |
        v   arrange, pack and write the image, block by block
        |
        v   first block, container with all hashes and its signature, installation data
        |
        v   open the finished package again and compare its files
        |
fake-signed package
```
