export function repeatString(str: string, targetBytes: number): Uint8Array {
  if (targetBytes < 0 || !Number.isInteger(targetBytes)) {
    throw new Error("targetBytes must be a non-negative integer");
  }
  if (targetBytes === 0) return new Uint8Array(0);

  const encoder = new TextEncoder();
  const encoded = encoder.encode(str);
  if (encoded.byteLength === 0) {
    throw new Error("Cannot repeat an empty string to a non-zero byte length");
  }

  const out = new Uint8Array(targetBytes);
  let offset = 0;

  while (offset < targetBytes) {
    const remaining = targetBytes - offset;
    if (encoded.byteLength <= remaining) {
      out.set(encoded, offset);
      offset += encoded.byteLength;
    } else {
      // Slice safely so we never cut a multi-byte UTF-8 character in half
      let sliceLen = remaining;
      // Back up if landing on a UTF-8 continuation byte (10xxxxxx)
      while (sliceLen > 0 && (encoded[sliceLen] & 0b1100_0000) === 0b1000_0000) {
        sliceLen--;
      }
      out.set(encoded.subarray(0, sliceLen), offset);
      break; // remaining trailing bytes (0..3 B) stay 0x00
    }
  }

  return out;
}
