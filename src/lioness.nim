## LIONESS wide block cipher for Nim.
##
## A 4-round Luby-Rackoff construction using ChaCha20 as the stream cipher
## and BLAKE2b as the hash/MAC function.
##
## Compatible with the go-lioness and lioness-rs implementations when using
## ChaCha20 + BLAKE2b.
##
## Reference: "Two Practical and Provably Secure Block Ciphers: BEAR and LION"
##            by Ross Anderson and Eli Biham (1996)
##
## Usage:
##   ```nim
##   import lioness
##
##   var key: LionessKey
##   # ... fill key with 192 random bytes ...
##
##   var data = newSeq[byte](1024)
##   # ... fill data ...
##
##   lionessEncrypt(key, data)
##   lionessDecrypt(key, data)
##   ```

import lioness/chacha20
import nimcrypto/blake2

const
  StreamKeyLen* = 32       ## ChaCha20 key length
  HashKeyLen* = 64         ## BLAKE2b MAC key length
  HashOutLen* = 32         ## BLAKE2b output length (256-bit)
  LionessKeyLen* = StreamKeyLen * 2 + HashKeyLen * 2  ## Total key: 192 bytes
  MinBlockLen* = HashOutLen + 1  ## Minimum plaintext: 33 bytes

type
  Blake2b256* = Blake2bContext[256]  ## BLAKE2b with 32-byte output

  LionessKey* = array[LionessKeyLen, byte]

  LionessError* = object of CatchableError

proc streamRound(data: var openArray[byte], lStart, lLen, rStart, rLen: int,
                 subkey: openArray[byte]) =
  ## Apply a stream cipher round: R = R XOR ChaCha20(key = L XOR subkey)
  var streamKey: array[StreamKeyLen, byte]
  for i in 0 ..< StreamKeyLen:
    streamKey[i] = data[lStart + i] xor subkey[i]

  var zeroNonce: array[8, byte]  # All-zero nonce
  var keystream = newSeq[byte](rLen)
  chacha20Keystream(streamKey, zeroNonce, keystream)

  for i in 0 ..< rLen:
    data[rStart + i] = data[rStart + i] xor keystream[i]

proc hashRound(data: var openArray[byte], lStart, lLen, rStart, rLen: int,
               subkey: openArray[byte]) =
  ## Apply a hash round: L = L XOR BLAKE2b-MAC(key = subkey, data = R)
  var ctx: Blake2b256
  ctx.init(subkey)
  ctx.update(data.toOpenArray(rStart, rStart + rLen - 1))
  var mac: array[HashOutLen, byte]
  discard ctx.finish(mac)

  for i in 0 ..< lLen:
    data[lStart + i] = data[lStart + i] xor mac[i]

proc lionessEncrypt*(key: LionessKey, data: var openArray[byte]) =
  ## Encrypt data in-place with the LIONESS wide block cipher.
  ##
  ## The data buffer must be at least MinBlockLen (33) bytes.
  ## The entire buffer is treated as a single wide block.
  if data.len < MinBlockLen:
    raise newException(LionessError,
      "block too small: " & $data.len & " < " & $MinBlockLen)

  let lLen = HashOutLen  # 32 bytes
  let rLen = data.len - lLen

  # Extract subkeys
  var k1: array[StreamKeyLen, byte]
  var k2: array[HashKeyLen, byte]
  var k3: array[StreamKeyLen, byte]
  var k4: array[HashKeyLen, byte]

  copyMem(addr k1[0], unsafeAddr key[0], StreamKeyLen)
  copyMem(addr k2[0], unsafeAddr key[StreamKeyLen], HashKeyLen)
  copyMem(addr k3[0], unsafeAddr key[StreamKeyLen + HashKeyLen], StreamKeyLen)
  copyMem(addr k4[0], unsafeAddr key[StreamKeyLen + HashKeyLen + StreamKeyLen], HashKeyLen)

  # Round 1: R = R XOR S(L XOR K1)
  streamRound(data, 0, lLen, lLen, rLen, k1)
  # Round 2: L = L XOR H(K2, R)
  hashRound(data, 0, lLen, lLen, rLen, k2)
  # Round 3: R = R XOR S(L XOR K3)
  streamRound(data, 0, lLen, lLen, rLen, k3)
  # Round 4: L = L XOR H(K4, R)
  hashRound(data, 0, lLen, lLen, rLen, k4)

proc lionessDecrypt*(key: LionessKey, data: var openArray[byte]) =
  ## Decrypt data in-place with the LIONESS wide block cipher.
  ##
  ## The data buffer must be at least MinBlockLen (33) bytes.
  if data.len < MinBlockLen:
    raise newException(LionessError,
      "block too small: " & $data.len & " < " & $MinBlockLen)

  let lLen = HashOutLen
  let rLen = data.len - lLen

  # Extract subkeys
  var k1: array[StreamKeyLen, byte]
  var k2: array[HashKeyLen, byte]
  var k3: array[StreamKeyLen, byte]
  var k4: array[HashKeyLen, byte]

  copyMem(addr k1[0], unsafeAddr key[0], StreamKeyLen)
  copyMem(addr k2[0], unsafeAddr key[StreamKeyLen], HashKeyLen)
  copyMem(addr k3[0], unsafeAddr key[StreamKeyLen + HashKeyLen], StreamKeyLen)
  copyMem(addr k4[0], unsafeAddr key[StreamKeyLen + HashKeyLen + StreamKeyLen], HashKeyLen)

  # Decrypt is encrypt in reverse order
  # Round 1: L = L XOR H(K4, R)
  hashRound(data, 0, lLen, lLen, rLen, k4)
  # Round 2: R = R XOR S(L XOR K3)
  streamRound(data, 0, lLen, lLen, rLen, k3)
  # Round 3: L = L XOR H(K2, R)
  hashRound(data, 0, lLen, lLen, rLen, k2)
  # Round 4: R = R XOR S(L XOR K1)
  streamRound(data, 0, lLen, lLen, rLen, k1)
