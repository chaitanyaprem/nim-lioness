## Pure Nim implementation of ChaCha20 stream cipher.
##
## Implements the original DJB variant with 256-bit key, 64-bit nonce, 64-bit counter.
## Reference: https://cr.yp.to/chacha/chacha-20080128.pdf

proc rotl32(v: uint32, n: int): uint32 {.inline.} =
  (v shl n) or (v shr (32 - n))

proc quarterRound(state: var array[16, uint32], a, b, c, d: int) {.inline.} =
  state[a] += state[b]; state[d] = rotl32(state[d] xor state[a], 16)
  state[c] += state[d]; state[b] = rotl32(state[b] xor state[c], 12)
  state[a] += state[b]; state[d] = rotl32(state[d] xor state[a], 8)
  state[c] += state[d]; state[b] = rotl32(state[b] xor state[c], 7)

proc leLoad32(src: openArray[byte], offset: int): uint32 {.inline.} =
  uint32(src[offset]) or
    (uint32(src[offset + 1]) shl 8) or
    (uint32(src[offset + 2]) shl 16) or
    (uint32(src[offset + 3]) shl 24)

proc leStore32(dst: var openArray[byte], offset: int, val: uint32) {.inline.} =
  dst[offset + 0] = byte(val and 0xFF)
  dst[offset + 1] = byte((val shr 8) and 0xFF)
  dst[offset + 2] = byte((val shr 16) and 0xFF)
  dst[offset + 3] = byte((val shr 24) and 0xFF)

proc initState(key: openArray[byte], nonce: openArray[byte]): array[16, uint32] =
  ## Initialize ChaCha20 state with "expand 32-byte k" constant, key, counter=0, nonce.
  assert key.len == 32
  assert nonce.len == 8

  # Constant: "expand 32-byte k"
  result[0] = 0x61707865'u32
  result[1] = 0x3320646e'u32
  result[2] = 0x79622d32'u32
  result[3] = 0x6b206574'u32

  # Key (words 4..11)
  for i in 0 ..< 8:
    result[4 + i] = leLoad32(key, i * 4)

  # Counter (words 12..13), starts at 0
  result[12] = 0'u32
  result[13] = 0'u32

  # Nonce (words 14..15)
  result[14] = leLoad32(nonce, 0)
  result[15] = leLoad32(nonce, 4)

proc chacha20Block(state: var array[16, uint32], output: var array[64, byte]) =
  ## Generate one 64-byte keystream block and increment counter.
  var working = state

  # 20 rounds = 10 double-rounds
  for _ in 0 ..< 10:
    # Column rounds
    quarterRound(working, 0, 4,  8, 12)
    quarterRound(working, 1, 5,  9, 13)
    quarterRound(working, 2, 6, 10, 14)
    quarterRound(working, 3, 7, 11, 15)
    # Diagonal rounds
    quarterRound(working, 0, 5, 10, 15)
    quarterRound(working, 1, 6, 11, 12)
    quarterRound(working, 2, 7,  8, 13)
    quarterRound(working, 3, 4,  9, 14)

  # Add original state
  for i in 0 ..< 16:
    working[i] += state[i]

  # Serialize to little-endian bytes
  for i in 0 ..< 16:
    leStore32(output, i * 4, working[i])

  # Increment 64-bit counter (words 12..13)
  state[12] += 1
  if state[12] == 0:
    state[13] += 1

proc chacha20Xor*(key: openArray[byte], nonce: openArray[byte],
                  data: var openArray[byte]) =
  ## XOR data in-place with ChaCha20 keystream.
  ## key must be 32 bytes, nonce must be 8 bytes.
  assert key.len == 32
  assert nonce.len == 8

  var state = initState(key, nonce)
  var ksBlock: array[64, byte]
  var pos = 0

  while pos < data.len:
    chacha20Block(state, ksBlock)
    let remaining = min(64, data.len - pos)
    for i in 0 ..< remaining:
      data[pos + i] = data[pos + i] xor ksBlock[i]
    pos += 64

proc chacha20Keystream*(key: openArray[byte], nonce: openArray[byte],
                        output: var openArray[byte]) =
  ## Generate ChaCha20 keystream into output buffer.
  ## key must be 32 bytes, nonce must be 8 bytes.
  assert key.len == 32
  assert nonce.len == 8

  var state = initState(key, nonce)
  var ksBlock: array[64, byte]
  var pos = 0

  while pos < output.len:
    chacha20Block(state, ksBlock)
    let remaining = min(64, output.len - pos)
    for i in 0 ..< remaining:
      output[pos + i] = ksBlock[i]
    pos += 64
