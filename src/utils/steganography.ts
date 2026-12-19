import { deflateSync, inflateSync, strFromU8, strToU8 } from 'fflate';

/**
 * Supports:
 * - STG1 (legacy text payload, 100% backwards compatible)
 *   [4B "STG1"][4B len][1B encryptedFlag][deflate(utf8) or encrypt(deflate(utf8))]
 * - STG2 (supports text or binary file with filename/MIME metadata)
 *   [4B "STG2"][4B len][1B encryptedFlag][payload]
 *   where uncompressed inner data is [4B metaLen][JSON meta][raw bytes]
 */
export type MagicVersion = 'STG1' | 'STG2';

export interface CarrierStats {
  width: number;
  height: number;
  capacityBytes: number;
}

export interface DecodedEnvelope {
  magic: MagicVersion;
  kind: 'text' | 'file';
  filename?: string;
  mime?: string;
  bytes: Uint8Array;
  encrypted: boolean;
}

export function getCapacity(width: number, height: number): number {
  return Math.max(0, Math.floor((width * height * 4) / 8) - 9);
}

export function encodeLSB(imageData: ImageData, data: Uint8Array): number {
  const pixels = imageData.data;
  const totalBits = data.length * 8;
  if (totalBits > pixels.length) {
    throw new Error(`Payload (${data.length} B) exceeds image capacity (${Math.floor(pixels.length / 8)} B).`);
  }
  let changedChannels = 0;
  for (let bitIndex = 0; bitIndex < totalBits; bitIndex++) {
    const bit = (data[bitIndex >>> 3] >>> (7 - (bitIndex & 7))) & 1;
    const prev = pixels[bitIndex];
    const next = (prev & 0xfe) | bit;
    if (prev !== next) changedChannels++;
    pixels[bitIndex] = next;
  }
  return changedChannels;
}

export function peekHeader(imageData: ImageData): { magic: MagicVersion; dataLength: number; isEncrypted: boolean } | null {
  const pixels = imageData.data;
  if (pixels.length < 72) return null;
  const header = new Uint8Array(9);
  for (let i = 0; i < 72; i++) {
    header[i >>> 3] |= (pixels[i] & 1) << (7 - (i & 7));
  }
  const magic = strFromU8(header.subarray(0, 4));
  if (magic !== 'STG1' && magic !== 'STG2') return null;
  const dataLength = new DataView(header.buffer, 4, 4).getUint32(0);
  if (72 + dataLength * 8 > pixels.length) return null;
  return { magic, dataLength, isEncrypted: header[8] === 1 };
}

export function decodeLSB(imageData: ImageData): { magic: MagicVersion; dataBlob: Uint8Array; isEncrypted: boolean } | null {
  const hdr = peekHeader(imageData);
  if (!hdr) return null;
  const pixels = imageData.data;
  const totalBits = 72 + hdr.dataLength * 8;
  const full = new Uint8Array(9 + hdr.dataLength);
  for (let i = 0; i < totalBits; i++) {
    full[i >>> 3] |= (pixels[i] & 1) << (7 - (i & 7));
  }
  return { magic: hdr.magic, dataBlob: full.subarray(9), isEncrypted: hdr.isEncrypted };
}

export function wrapPayload(magic: MagicVersion, blob: Uint8Array, isEncrypted: boolean): Uint8Array {
  const header = new Uint8Array(9);
  header.set(strToU8(magic), 0);
  new DataView(header.buffer, 4, 4).setUint32(0, blob.length);
  header[8] = isEncrypted ? 1 : 0;
  const out = new Uint8Array(9 + blob.length);
  out.set(header, 0);
  out.set(blob, 9);
  return out;
}

export function packStg2(kind: 'text' | 'file', bytes: Uint8Array, filename?: string, mime?: string): Uint8Array {
  const metaBytes = strToU8(JSON.stringify({ kind, filename, mime }));
  const out = new Uint8Array(4 + metaBytes.length + bytes.length);
  new DataView(out.buffer, 0, 4).setUint32(0, metaBytes.length);
  out.set(metaBytes, 4);
  out.set(bytes, 4 + metaBytes.length);
  return deflateSync(out);
}

export function unpackEnvelope(magic: MagicVersion, compressed: Uint8Array, encrypted: boolean): DecodedEnvelope {
  const raw = inflateSync(compressed);
  if (magic === 'STG1') {
    return { magic, kind: 'text', bytes: raw, encrypted };
  }
  const metaLen = new DataView(raw.buffer, raw.byteOffset, 4).getUint32(0);
  const meta = JSON.parse(strFromU8(raw.subarray(4, 4 + metaLen)));
  return {
    magic,
    kind: meta.kind === 'file' ? 'file' : 'text',
    filename: meta.filename,
    mime: meta.mime,
    bytes: raw.subarray(4 + metaLen),
    encrypted,
  };
}

export function compressLegacy(data: Uint8Array): Uint8Array {
  return deflateSync(data);
}

export function renderDiffCanvas(
  canvas: HTMLCanvasElement,
  original: ImageData,
  stego: ImageData,
  mode: 'stego' | 'original' | 'diff' | 'plane-r' | 'plane-g' | 'plane-b',
): void {
  canvas.width = original.width;
  canvas.height = original.height;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  if (mode === 'original') {
    ctx.putImageData(original, 0, 0);
    return;
  }
  if (mode === 'stego') {
    ctx.putImageData(stego, 0, 0);
    return;
  }

  const out = ctx.createImageData(original.width, original.height);
  const a = original.data;
  const b = stego.data;
  const d = out.data;

  for (let i = 0; i < a.length; i += 4) {
    if (mode === 'diff') {
      const dr = a[i] !== b[i] ? 255 : 0;
      const dg = a[i + 1] !== b[i + 1] ? 255 : 0;
      const db = a[i + 2] !== b[i + 2] ? 255 : 0;
      const da = a[i + 3] !== b[i + 3] ? 255 : 0;
      d[i] = dr || da ? 249 : 11;
      d[i + 1] = dg || da ? 115 : 11;
      d[i + 2] = db ? 238 : 14;
      d[i + 3] = 255;
    } else {
      const ch = mode === 'plane-r' ? 0 : mode === 'plane-g' ? 1 : 2;
      const v = (b[i + ch] & 1) * 255;
      d[i] = mode === 'plane-r' ? v : v * 0.25;
      d[i + 1] = mode === 'plane-g' ? v : v * 0.35;
      d[i + 2] = mode === 'plane-b' ? v : v * 0.25;
      d[i + 3] = 255;
    }
  }
  ctx.putImageData(out, 0, 0);
}
