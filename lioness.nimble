# Package
version       = "0.1.0"
author        = "chaitanyaprem"
description   = "LIONESS wide block cipher (ChaCha20 + BLAKE2b) for Nim"
license       = "MIT"
srcDir        = "src"

# Dependencies
requires "nim >= 1.6.0"
requires "nimcrypto >= 0.6.0"

# Tasks
task test, "Run test suite":
  exec "nim c -r tests/test_lioness.nim"
