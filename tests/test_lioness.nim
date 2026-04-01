## Tests for the LIONESS wide block cipher.
##
## Includes:
## - ChaCha20 test vectors
## - BLAKE2b test vectors (using nimcrypto)
## - LIONESS round-trip tests
## - Cross-implementation test vector from burdges/lioness-rs

import std/[unittest, strutils]
import ../src/lioness
import ../src/lioness/chacha20
import nimcrypto/blake2

proc fromHex(s: string): seq[byte] =
  result = newSeq[byte](s.len div 2)
  for i in 0 ..< result.len:
    result[i] = byte(parseHexInt(s[i*2 .. i*2+1]))

# ---- ChaCha20 Tests ----

suite "ChaCha20":
  test "zero key and zero nonce produces known keystream":
    # ChaCha20 with all-zero key and nonce, first block
    var key: array[32, byte]
    var nonce: array[8, byte]
    var output: array[64, byte]

    chacha20Keystream(key, nonce, output)

    # First 64 bytes of ChaCha20 keystream with zero key/nonce (DJB variant)
    let expected = fromHex(
      "76b8e0ada0f13d90405d6ae55386bd28" &
      "bdd219b8a08ded1aa836efcc8b770dc7" &
      "da41597c5157488d7724e03fb8d84a37" &
      "6a43b8f41518a11cc387b669b2ee6586")

    for i in 0 ..< 64:
      check output[i] == expected[i]

  test "encrypt then decrypt is identity":
    var key: array[32, byte]
    var nonce: array[8, byte]
    for i in 0 ..< 32:
      key[i] = byte(i)
    for i in 0 ..< 8:
      nonce[i] = byte(i + 100)

    var data = newSeq[byte](256)
    for i in 0 ..< data.len:
      data[i] = byte(i mod 256)

    let original = data

    chacha20Xor(key, nonce, data)
    check data != original

    chacha20Xor(key, nonce, data)
    check data == original

# ---- BLAKE2b Tests (nimcrypto) ----

suite "BLAKE2b":
  test "unkeyed BLAKE2b-256 of empty string":
    var ctx: Blake2bContext[256]
    ctx.init()
    var output: array[32, byte]
    discard ctx.finish(output)

    # Verified against Python hashlib.blake2b(b'', digest_size=32)
    let expected = fromHex(
      "0e5751c026e543b2e8ab2eb06099daa1" &
      "d1e5df47778f7787faab45cdf12fe3a8")

    for i in 0 ..< 32:
      check output[i] == expected[i]

  test "unkeyed BLAKE2b-512 of 'abc'":
    var ctx: blake2_512
    ctx.init()
    ctx.update(@[byte('a'), byte('b'), byte('c')])
    let digest = ctx.finish()

    # Verified against Python hashlib.blake2b(b'abc', digest_size=64)
    let expected = fromHex(
      "ba80a53f981c4d0d6a2797b69f12f6e9" &
      "4c212f14685ac4b74b12bb6fdbffa2d1" &
      "7d87c5392aab792dc252d5de4533cc95" &
      "18d38aa8dbf1925ab92386edd4009923")

    for i in 0 ..< 64:
      check digest.data[i] == expected[i]

  test "keyed MAC produces different output than unkeyed":
    let data = @[byte(1), byte(2), byte(3)]
    var key: array[32, byte]
    for i in 0 ..< 32:
      key[i] = byte(i)

    var ctxUnkeyed: Blake2bContext[256]
    ctxUnkeyed.init()
    ctxUnkeyed.update(data)
    var unkeyed: array[32, byte]
    discard ctxUnkeyed.finish(unkeyed)

    var ctxKeyed: Blake2bContext[256]
    ctxKeyed.init(key)
    ctxKeyed.update(data)
    var keyed: array[32, byte]
    discard ctxKeyed.finish(keyed)

    check unkeyed != keyed

# ---- LIONESS Tests ----

suite "LIONESS":
  test "encrypt then decrypt is identity (minimal block)":
    var key: LionessKey
    for i in 0 ..< LionessKeyLen:
      key[i] = byte(i mod 256)

    var data = newSeq[byte](MinBlockLen)
    for i in 0 ..< data.len:
      data[i] = byte(i * 7 mod 256)

    let original = data

    lionessEncrypt(key, data)
    check data != original

    lionessDecrypt(key, data)
    check data == original

  test "encrypt then decrypt is identity (1 KB block)":
    var key: LionessKey
    for i in 0 ..< LionessKeyLen:
      key[i] = byte((i * 37 + 13) mod 256)

    var data = newSeq[byte](1024)
    for i in 0 ..< data.len:
      data[i] = byte((i * 3 + 1) mod 256)

    let original = data

    lionessEncrypt(key, data)
    check data != original

    lionessDecrypt(key, data)
    check data == original

  test "encrypt then decrypt is identity (large block)":
    var key: LionessKey
    for i in 0 ..< LionessKeyLen:
      key[i] = byte((i * 53 + 7) mod 256)

    var data = newSeq[byte](32 * 1024)  # 32 KB
    for i in 0 ..< data.len:
      data[i] = byte((i * 11 + 3) mod 256)

    let original = data

    lionessEncrypt(key, data)
    check data != original

    lionessDecrypt(key, data)
    check data == original

  test "different keys produce different ciphertexts":
    var key1, key2: LionessKey
    for i in 0 ..< LionessKeyLen:
      key1[i] = byte(i mod 256)
      key2[i] = byte((i + 1) mod 256)

    var data1 = newSeq[byte](128)
    var data2 = newSeq[byte](128)
    for i in 0 ..< 128:
      data1[i] = byte(i)
      data2[i] = byte(i)

    lionessEncrypt(key1, data1)
    lionessEncrypt(key2, data2)

    check data1 != data2

  test "block too small raises error":
    var key: LionessKey
    var data = newSeq[byte](32)  # Too small (< MinBlockLen)

    expect LionessError:
      lionessEncrypt(key, data)

  test "all-zero plaintext does not produce all-zero ciphertext":
    var key: LionessKey
    for i in 0 ..< LionessKeyLen:
      key[i] = byte(42)

    var data = newSeq[byte](256)  # All zeros

    lionessEncrypt(key, data)

    var allZero = true
    for b in data:
      if b != 0:
        allZero = false
        break
    check not allZero

  test "cross-compatibility with burdges/lioness-rs (512-byte block)":
    # Test vector from https://github.com/burdges/lioness-rs
    # Verifies byte-level compatibility with the Rust lioness crate
    let keyBytes = fromHex(
      "0f2c69732932c99e56fa50fbb2763ad77ee221fc5d9e6c08f89fc577a7467f1e" &
      "e34003440ee2bfbfaac60912b0e547fbe9a6a9292db70bc718c6f2773ab198ac" &
      "8f255378f7ea799e1d4b8596079173b6e443c416f13195f1976acc03d53a4b85" &
      "81b609df3b7029d5b487051d5ae4189129c045edc8822e1f52e30251e4b322b3" &
      "f6d6e8bb0ddb0578dcba41603abf5e51848c84d2082d293f30a645faf4df028e" &
      "e2c40853ea33e40b55fca902371dc00dc1e0e77161bd097a59e8368bf99174d9")
    var key: LionessKey
    for i in 0 ..< LionessKeyLen:
      key[i] = keyBytes[i]

    var data = fromHex(
      "5ac4cb9674a8908915a2b1aaf2043271612531911a26186bd5c811951330753a" &
      "0e3259f3fcf52fb86e666ab4d96243e57d73b976611f928d44ad137799016861" &
      "576ca0a6b8a8a9e2ea02db71e71c9654e476ca845c44456eba62f11f004b2227" &
      "56e485185c446c30b7a05cf9acd53b3131227b428da5c9601664d45ae5c23879" &
      "56307961a0680894844190605dce0c86e597105884e151eb8a005eda08ff5891" &
      "a6b40bae299cddad979063a9a356f3477feabb9cc7bd80a1e2d6a419fcd8af9e" &
      "98f7b193c71bd6056d7634b8c2b8f85920f314554104659e52d9266ddbc2ac40" &
      "c1b875f6b00225f832cf310e139ad8cc2568608f0323534fa15a84280e776e7e" &
      "1167a001f6e18c49f3cd02c19837da47ac091219ee2fdb4458836db20cbd362b" &
      "b65add9b40f2817f666caf19787abc2013737eea8c7552d755a29beba5da3195" &
      "6f75fe7628221fe8d0a75da5bee39af956a2246c5a339560dcf029eb76d19196" &
      "3354b70142df29ec69930977ce2f0e491513664ce83a8fa75f3e698530cf9daf" &
      "bdb90b19745e9257d03d7320c6d306f529eda242cb3f6f452a943f6e1c04eb02" &
      "cbb0368d79e49a2b42ac3ff7cd9a5686bfdb90a29322016bbcef5c733f451a9f" &
      "4ea7c534116158eb611796d47b83ffe7cd6e6c11d56e2d26c7a386853212a2f9" &
      "2efeabc74e8fe69e3d374d7b033d0ec9862221435b14ad534217ad7da50bc236")

    let expectedOutput = fromHex(
      "9eb45ca2ca4d0b6ff05a749511aad1357aa64caf9ce547c7388fe24fd1300fe8" &
      "56bb5c396869acd21c45805e6a7c8a1b7f71cc5f0ea9dd0c4ecd4bba9a7a4853" &
      "bc352bc9f6562e9907973f91fbcf7c710f5a89abc8eb4489b90e8111cbf85ffd" &
      "595d603268ddceb40e39e747a4e7bd5c965585b6964e180bd6ccb9d0fad210c7" &
      "f7dd6f90cf6db9bda70d41d3922cedec5ea147ef318de5f34e6fe5bd646859a9" &
      "d4171b973b6b58c8d7f94bc9eb293c197f3408a51e3626196e3f6bca625cef90" &
      "fa7a3e3713bdaebdda82f48db1a97c9ed5c48bc419dbc3d1f9ef43d1b17dd83c" &
      "966bde9d9360b7cdac0871844c27921dcf3bb7edce9fb24661a41a8f92c85029" &
      "25f062e9cd2f77c561e5825eae211657652330bc64cd63b18d1014975f167f8b" &
      "68d6e702dd3d3547971662238216cc5b07517cc90aaa49a61ee423861cdc49c0" &
      "e1f64e086007095a00f8adb0314fd85c88158001202edf2ed43c201176d6141e" &
      "469dd89430352a927ee22a41c62c8cfdfd5d592e76793e58a9c63b7fe6dad335" &
      "d7acec90727675854d7708358115794e013bb4fdb504c44e21ce500f764fac21" &
      "1e8de20b81ca55fc778ace024d2a40045241e71b023ceb519c8c28285c333b9f" &
      "90f5e2cde21ca6744e43f89d00545dd34df072c7214f6cbd2123c4b061361460" &
      "9961dd855d6d611c3018e4df3550b4e93f33f7c3e8b2c890ca0405c957aa277d")

    lionessEncrypt(key, data)
    check data == expectedOutput

    # Verify round-trip
    lionessDecrypt(key, data)
    let originalInput = fromHex(
      "5ac4cb9674a8908915a2b1aaf2043271612531911a26186bd5c811951330753a" &
      "0e3259f3fcf52fb86e666ab4d96243e57d73b976611f928d44ad137799016861" &
      "576ca0a6b8a8a9e2ea02db71e71c9654e476ca845c44456eba62f11f004b2227" &
      "56e485185c446c30b7a05cf9acd53b3131227b428da5c9601664d45ae5c23879" &
      "56307961a0680894844190605dce0c86e597105884e151eb8a005eda08ff5891" &
      "a6b40bae299cddad979063a9a356f3477feabb9cc7bd80a1e2d6a419fcd8af9e" &
      "98f7b193c71bd6056d7634b8c2b8f85920f314554104659e52d9266ddbc2ac40" &
      "c1b875f6b00225f832cf310e139ad8cc2568608f0323534fa15a84280e776e7e" &
      "1167a001f6e18c49f3cd02c19837da47ac091219ee2fdb4458836db20cbd362b" &
      "b65add9b40f2817f666caf19787abc2013737eea8c7552d755a29beba5da3195" &
      "6f75fe7628221fe8d0a75da5bee39af956a2246c5a339560dcf029eb76d19196" &
      "3354b70142df29ec69930977ce2f0e491513664ce83a8fa75f3e698530cf9daf" &
      "bdb90b19745e9257d03d7320c6d306f529eda242cb3f6f452a943f6e1c04eb02" &
      "cbb0368d79e49a2b42ac3ff7cd9a5686bfdb90a29322016bbcef5c733f451a9f" &
      "4ea7c534116158eb611796d47b83ffe7cd6e6c11d56e2d26c7a386853212a2f9" &
      "2efeabc74e8fe69e3d374d7b033d0ec9862221435b14ad534217ad7da50bc236")
    check data == originalInput
