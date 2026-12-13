# How caching works

To know if the storage contains the artifact we need, we are
computing some hashes to make sure the input is the same.

Because the configuration and environment matter, the hash
computation takes a few parameters into account.

## How hash keys are computed.

### Rust

We generate a blake3 digest for each file compiled.
In parallel, we also take into account in the hash:
* Path to the rustc executable
* Host triple for this rustc
* Path to the rustc sysroot
* digests of all the shared libraries in rustc's $sysroot/lib
* Verified compiler-reported dependency closure
* Parsed arguments from the rustc invocation
  
See https://github.com/mozilla/sccache/blob/8567bbe2ba493153e76177c1f9a6f98cc7ba419f/src/compiler/rust.rs#L122 for the full list

### C/C++ compiler

For C/C++, the hash is generated with a blake3 digest of the preprocessed
file (-E with gcc/clang). Multiple distinct `-arch` operands instead select
the native exact-driver path, which discovers dependencies separately for
each architecture and executes the original universal build on the worker.

We also take into account in the hash:
* Hash of the compiler binary
* Hash of the assembler binary the compiler hands the compilation off to, and
  the version it reports, when there is one: GCC always assembles that way,
  clang only with `-fno-integrated-as`
* Programming language
* File name of the input, without its directory, since the compiler records it
  in the object file
* Flag required to compile for the given language
* File in which to generate dependencies.
* Commandline arguments for dependency generation
* Commandline arguments for the preprocessor
* Commandline arguments specifying the architecture to compile for
* Extra files that need to have their contents hashed
* Whether the compilation is generating profiling or coverage data
* Color mode
* Environment variables

See https://github.com/mozilla/sccache/blob/8567bbe2ba493153e76177c1f9a6f98cc7ba419f/src/compiler/c.rs#L84

C/C++ preprocessing runs as input discovery. The host-local preparation memo
can reuse the retained source stream and dependencies, including native CPU
selection. The resulting action and input tree are the native cache identity.
Timing and statistics reports are ordinary retained outputs: normal hits replay
the original report, and `SCCACHE_RECACHE=1` requests a new execution when actual
timing measurements are needed. See [native CAS](NativeCache.md).
