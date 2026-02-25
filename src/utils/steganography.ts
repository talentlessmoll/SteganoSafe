import { strToU8, strFromU8, deflateSync, inflateSync } from 'fflate';

/**
 * Steganography Utility
 * 
 * Data Format:
 * [4 bytes: Magic Number 'STG1']
 * [4 bytes: Data Length (Uint32)]
 * [1 byte: Is Encrypted (0 or 1)]
 * [Data (Compressed + Optional Encrypted Blob)]
 * 
 * If Encrypted, Data Blob contains: [Salt (16) + IV (12) + Ciphertext]
 */

const MAGIC_NUMBER = 'STG1';

export const getCapacity = (width: number, height: number): number => {
  // Each pixel has 4 channels (RGBA). 
  // We use the LSB of each channel.
  return Math.floor((width * height * 4) / 8);
};

export const encodeLSB = (imageData: ImageData, data: Uint8Array): void => {
  const pixels = imageData.data;
  let bitIndex = 0;
  const totalBits = data.length * 8;

  // We must ensure we don't exceed the pixel array length
  if (totalBits > pixels.length) {
    throw new Error('Data too large for image capacity.');
  }

  for (let i = 0; i < pixels.length && bitIndex < totalBits; i++) {
    const byteIndex = Math.floor(bitIndex / 8);
    const bitOffset = bitIndex % 8;
    // Extract bit from MSB to LSB (7 down to 0)
    const bit = (data[byteIndex] >> (7 - bitOffset)) & 1;

    // Clear LSB and set it to our bit
    pixels[i] = (pixels[i] & 0xFE) | bit;
    bitIndex++;
  }
};

export const decodeLSB = (imageData: ImageData): Uint8Array | null => {
  const pixels = imageData.data;
  
  // 1. Extract Header to find length and encryption status
  // Header: Magic (4) + Length (4) + IsEncrypted (1) = 9 bytes = 72 bits
  const headerBits = 72;
  if (pixels.length < headerBits) return null;

  const headerBytes = new Uint8Array(9);
  for (let i = 0; i < headerBits; i++) {
    const bit = pixels[i] & 1;
    const byteIndex = Math.floor(i / 8);
    const bitOffset = i % 8;
    headerBytes[byteIndex] |= (bit << (7 - bitOffset));
  }

  const magic = strFromU8(headerBytes.slice(0, 4));
  if (magic !== MAGIC_NUMBER) return null;

  const dataView = new DataView(headerBytes.buffer, 4, 4);
  const dataLength = dataView.getUint32(0);
  
  // Total bits to extract: Header (72) + Data (dataLength * 8)
  const totalBitsToExtract = headerBits + (dataLength * 8);

  if (totalBitsToExtract > pixels.length) return null;

  const fullData = new Uint8Array(Math.ceil(totalBitsToExtract / 8));
  // Re-extract everything including header for simplicity or just skip header
  for (let i = 0; i < totalBitsToExtract; i++) {
    const bit = pixels[i] & 1;
    const byteIndex = Math.floor(i / 8);
    const bitOffset = i % 8;
    fullData[byteIndex] |= (bit << (7 - bitOffset));
  }

  return fullData;
};

export const prepareData = (
  rawData: Uint8Array, 
  isEncrypted: boolean
): Uint8Array => {
  // Compress raw data (if encrypted, rawData is already the [Salt+IV+Ciphertext] blob)
  // Actually, we should compress BEFORE encryption for better efficiency, 
  // but the user request implies the encrypted blob is what we embed.
  // Let's stick to: [Header] + [Data Blob]
  
  const magicBytes = strToU8(MAGIC_NUMBER);
  const lengthBytes = new Uint8Array(4);
  new DataView(lengthBytes.buffer).setUint32(0, rawData.length);
  
  const encryptedFlag = new Uint8Array([isEncrypted ? 1 : 0]);
  
  const header = new Uint8Array([...magicBytes, ...lengthBytes, ...encryptedFlag]);
  
  const combined = new Uint8Array(header.length + rawData.length);
  combined.set(header, 0);
  combined.set(rawData, header.length);
  
  return combined;
};

export const extractFromPrepared = (
  preparedData: Uint8Array
): { 
  dataBlob: Uint8Array; 
  isEncrypted: boolean; 
} => {
  const isEncrypted = preparedData[8] === 1;
  const dataView = new DataView(preparedData.buffer, 4, 4);
  const dataLength = dataView.getUint32(0);
  
  const dataBlob = preparedData.slice(9, 9 + dataLength);
  return { dataBlob, isEncrypted };
};

export const decompressData = (data: Uint8Array): Uint8Array => {
  return inflateSync(data);
};

export const compressData = (data: Uint8Array): Uint8Array => {
  return deflateSync(data);
};
