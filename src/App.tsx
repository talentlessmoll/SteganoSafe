import React, { useEffect, useRef, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  FileUp,
  Image as ImageIcon,
  Layers,
  Lock,
  ScanEye,
  Unlock,
  Upload,
} from 'lucide-react';
import { strFromU8, strToU8 } from 'fflate';
import { decryptData, encryptData } from './utils/crypto';
import {
  DecodedEnvelope,
  decodeLSB,
  encodeLSB,
  getCapacity,
  packStg2,
  peekHeader,
  renderDiffCanvas,
  unpackEnvelope,
  wrapPayload,
} from './utils/steganography';

type ViewMode = 'stego' | 'original' | 'diff' | 'plane-r' | 'plane-g' | 'plane-b';

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

export default function App() {
  const [tab, setTab] = useState<'embed' | 'extract'>('embed');
  const [payloadKind, setPayloadKind] = useState<'text' | 'file'>('text');

  // Carrier
  const [carrierName, setCarrierName] = useState('');
  const [originalData, setOriginalData] = useState<ImageData | null>(null);
  const [stegoData, setStegoData] = useState<ImageData | null>(null);
  const [stegoBlobUrl, setStegoBlobUrl] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<ViewMode>('stego');
  const [changedBits, setChangedBits] = useState(0);
  const [payloadUsedBytes, setPayloadUsedBytes] = useState(0);

  // Embed inputs
  const [secretText, setSecretText] = useState('');
  const [secretFile, setSecretFile] = useState<File | null>(null);
  const [passphrase, setPassphrase] = useState('');
  const [showPass, setShowPass] = useState(false);

  // Extract state
  const [detectedHeader, setDetectedHeader] = useState<{ magic: string; dataLength: number; isEncrypted: boolean } | null>(null);
  const [decodePass, setDecodePass] = useState('');
  const [extracted, setExtracted] = useState<DecodedEnvelope | null>(null);

  const [status, setStatus] = useState<{ text: string; tone: 'ok' | 'err' | 'warn' } | null>(null);
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);

  const previewRef = useRef<HTMLCanvasElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const secretFileRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!previewRef.current || !originalData) return;
    renderDiffCanvas(previewRef.current, originalData, stegoData ?? originalData, stegoData ? viewMode : 'original');
  }, [originalData, stegoData, viewMode]);

  useEffect(() => () => { if (stegoBlobUrl) URL.revokeObjectURL(stegoBlobUrl); }, [stegoBlobUrl]);

  const capacity = originalData ? getCapacity(originalData.width, originalData.height) : 0;
  const estPayload = payloadKind === 'text' ? strToU8(secretText).length : secretFile?.size ?? 0;
  const capPct = capacity ? Math.min(100, (estPayload / capacity) * 100) : 0;

  const loadCarrier = (file: File) => {
    if (!file.type.startsWith('image/')) {
      setStatus({ text: 'Please select an image file (PNG recommended).', tone: 'err' });
      return;
    }
    const url = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      const c = document.createElement('canvas');
      c.width = img.width;
      c.height = img.height;
      const ctx = c.getContext('2d', { willReadFrequently: true });
      if (!ctx) return;
      ctx.drawImage(img, 0, 0);
      const data = ctx.getImageData(0, 0, img.width, img.height);
      setOriginalData(data);
      setStegoData(null);
      if (stegoBlobUrl) URL.revokeObjectURL(stegoBlobUrl);
      setStegoBlobUrl(null);
      setCarrierName(file.name);
      setExtracted(null);
      setChangedBits(0);
      setPayloadUsedBytes(0);
      const hdr = peekHeader(data);
      setDetectedHeader(hdr);
      if (hdr && tab === 'extract') {
        setStatus({
          text: `Detected ${hdr.magic} container (${fmtBytes(hdr.dataLength)}${hdr.isEncrypted ? ', AES-256-GCM locked' : ''}).`,
          tone: 'ok',
        });
      } else if (hdr) {
        setStatus({ text: `Note: this image already contains a ${hdr.magic} payload.`, tone: 'warn' });
      } else {
        setStatus({ text: `Loaded ${img.width}×${img.height} carrier (${fmtBytes(getCapacity(img.width, img.height))} usable).`, tone: 'ok' });
      }
      URL.revokeObjectURL(url);
    };
    img.src = url;
  };

  const generateSampleCarrier = () => {
    const w = 640, h = 420;
    const c = document.createElement('canvas');
    c.width = w; c.height = h;
    const ctx = c.getContext('2d')!;
    const grad = ctx.createLinearGradient(0, 0, w, h);
    grad.addColorStop(0, '#121821');
    grad.addColorStop(0.5, '#2b1c26');
    grad.addColorStop(1, '#182420');
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, w, h);
    for (let i = 0; i < 60; i++) {
      ctx.fillStyle = `rgba(${180 + (i * 7) % 70}, ${110 + (i * 11) % 80}, ${70 + (i * 13) % 120}, 0.14)`;
      ctx.beginPath();
      ctx.arc((i * 89) % w, (i * 53) % h, 18 + (i % 5) * 14, 0, Math.PI * 2);
      ctx.fill();
    }
    const data = ctx.getImageData(0, 0, w, h);
    setOriginalData(data);
    setStegoData(null);
    setCarrierName('darkroom-sample-640x420.png');
    setDetectedHeader(null);
    setStatus({ text: `Generated 640×420 PNG canvas (${fmtBytes(getCapacity(w, h))} capacity).`, tone: 'ok' });
  };

  const handleEmbed = async () => {
    if (!originalData) { setStatus({ text: 'Load or generate a carrier image first.', tone: 'err' }); return; }
    if (payloadKind === 'text' && !secretText) { setStatus({ text: 'Enter a secret message to hide.', tone: 'err' }); return; }
    if (payloadKind === 'file' && !secretFile) { setStatus({ text: 'Choose a file to embed.', tone: 'err' }); return; }

    setBusy(true);
    try {
      const rawBytes =
        payloadKind === 'text'
          ? strToU8(secretText)
          : new Uint8Array(await secretFile!.arrayBuffer());
      const compressed = packStg2(
        payloadKind,
        rawBytes,
        payloadKind === 'file' ? secretFile!.name : undefined,
        payloadKind === 'file' ? secretFile!.type || 'application/octet-stream' : undefined,
      );
      const isEnc = passphrase.length > 0;
      const blob = isEnc ? await encryptData(compressed, passphrase) : compressed;
      const wrapped = wrapPayload('STG2', blob, isEnc);

      const copy = new ImageData(new Uint8ClampedArray(originalData.data), originalData.width, originalData.height);
      const diffCount = encodeLSB(copy, wrapped);

      const c = document.createElement('canvas');
      c.width = copy.width; c.height = copy.height;
      c.getContext('2d')!.putImageData(copy, 0, 0);
      const pngBlob = await new Promise<Blob>((res, rej) =>
        c.toBlob((b) => (b ? res(b) : rej(new Error('PNG export failed'))), 'image/png'),
      );
      if (stegoBlobUrl) URL.revokeObjectURL(stegoBlobUrl);
      setStegoBlobUrl(URL.createObjectURL(pngBlob));
      setStegoData(copy);
      setChangedBits(diffCount);
      setPayloadUsedBytes(wrapped.length);
      setViewMode('diff');
      setStatus({
        text: `Embedded ${fmtBytes(wrapped.length)} (${((wrapped.length / capacity) * 100).toFixed(2)}% of capacity). Showing 255× LSB diff.`,
        tone: 'ok',
      });
    } catch (e) {
      setStatus({ text: e instanceof Error ? e.message : 'Embedding failed.', tone: 'err' });
    } finally {
      setBusy(false);
    }
  };

  const handleExtract = async () => {
    if (!originalData) { setStatus({ text: 'Load a PNG image to inspect.', tone: 'err' }); return; }
    setBusy(true);
    setExtracted(null);
    try {
      const res = decodeLSB(originalData);
      if (!res) {
        throw new Error('No STG1/STG2 steganographic header found in this image. Ensure it was saved as lossless PNG.');
      }
      if (res.isEncrypted && !decodePass) {
        throw new Error('This payload is AES-256-GCM encrypted. Enter the passphrase to unlock it.');
      }
      const compressed = res.isEncrypted ? await decryptData(res.dataBlob, decodePass) : res.dataBlob;
      const env = unpackEnvelope(res.magic, compressed, res.isEncrypted);
      setExtracted(env);
      setStatus({ text: `Extracted ${env.magic} ${env.kind} payload (${fmtBytes(env.bytes.length)}).`, tone: 'ok' });
    } catch (e) {
      setStatus({ text: e instanceof Error ? e.message : 'Extraction failed.', tone: 'err' });
    } finally {
      setBusy(false);
    }
  };

  const downloadExtractedFile = () => {
    if (!extracted) return;
    const ab = new ArrayBuffer(extracted.bytes.byteLength);
    new Uint8Array(ab).set(extracted.bytes);
    const url = URL.createObjectURL(new Blob([ab], { type: extracted.mime || 'application/octet-stream' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = extracted.filename || 'hidden-file.bin';
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <div className="min-h-screen bg-room ss-scanline text-light flex flex-col">
      {/* Darkroom Header */}
      <header className="border-b border-edge bg-tray/90 backdrop-blur-md sticky top-0 z-20">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-14 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <span className="w-2 h-2 rounded-full bg-safe shadow-[0_0_10px_#f97316]" />
            <span className="font-bold tracking-tight text-base">SteganoSafe</span>
            <span className="hidden sm:inline font-mono text-[10px] uppercase tracking-[0.16em] text-mute">
              LSB Darkroom · STG1/STG2
            </span>
          </div>
          <div className="flex items-center gap-2">
            <div className="inline-flex rounded-md border border-edge bg-room p-0.5">
              <button
                type="button"
                onClick={() => setTab('embed')}
                className={`inline-flex items-center gap-1.5 px-3 py-1 rounded text-xs font-medium cursor-pointer ${
                  tab === 'embed' ? 'bg-safe text-black font-semibold' : 'text-dim hover:text-light'
                }`}
              >
                <Lock className="w-3.5 h-3.5" /> Embed
              </button>
              <button
                type="button"
                onClick={() => setTab('extract')}
                className={`inline-flex items-center gap-1.5 px-3 py-1 rounded text-xs font-medium cursor-pointer ${
                  tab === 'extract' ? 'bg-optic text-black font-semibold' : 'text-dim hover:text-light'
                }`}
              >
                <Unlock className="w-3.5 h-3.5" /> Extract
              </button>
            </div>
            <a
              href="https://hexaro.name.ng"
              className="hidden sm:inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-edge bg-panel text-xs text-dim hover:text-light"
            >
              Hexaro <ExternalLink className="w-3 h-3" />
            </a>
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 py-6 space-y-5">
        {/* Status strip */}
        {status && (
          <div
            role="status"
            className={`px-3.5 py-2.5 rounded-md border font-mono text-xs ${
              status.tone === 'err'
                ? 'border-red-500/40 bg-red-500/10 text-red-300'
                : status.tone === 'warn'
                ? 'border-safe/40 bg-safe-soft text-orange-200'
                : 'border-optic/30 bg-optic-soft text-cyan-200'
            }`}
          >
            {status.text}
          </div>
        )}

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
          {/* Optical Inspection Viewport */}
          <section className="lg:col-span-7 rounded-lg border border-edge bg-tray overflow-hidden">
            <div className="px-4 py-3 border-b border-edge flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-mono text-dim min-w-0">
                <ScanEye className="w-4 h-4 text-safe shrink-0" />
                <span className="truncate">{carrierName || 'No carrier image loaded'}</span>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-edge-hi bg-panel text-xs font-medium hover:border-safe cursor-pointer"
                >
                  <Upload className="w-3.5 h-3.5" /> Load Image
                </button>
                {tab === 'embed' && (
                  <button
                    type="button"
                    onClick={generateSampleCarrier}
                    className="px-2.5 py-1 rounded border border-edge bg-room text-xs text-dim hover:text-light cursor-pointer"
                  >
                    Sample PNG
                  </button>
                )}
                <input
                  ref={fileInputRef}
                  type="file"
                  accept="image/*"
                  className="hidden"
                  onChange={(e) => e.target.files?.[0] && loadCarrier(e.target.files[0])}
                />
              </div>
            </div>

            <div className="ss-checker min-h-[280px] sm:min-h-[360px] flex items-center justify-center p-4">
              {originalData ? (
                <canvas
                  ref={previewRef}
                  className="max-w-full max-h-[420px] rounded border border-edge-hi object-contain"
                />
              ) : (
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="flex flex-col items-center gap-2.5 text-center p-8 rounded-lg border border-dashed border-edge-hi bg-tray/80 hover:border-safe cursor-pointer transition-colors"
                >
                  <ImageIcon className="w-7 h-7 text-safe" />
                  <p className="text-sm font-medium text-light">Drop or select a carrier image</p>
                  <p className="font-mono text-[11px] text-mute">
                    Lossless PNG required for extraction. Zero bytes leave this browser.
                  </p>
                </button>
              )}
            </div>

            {/* Bit-Plane / Diff Controls */}
            {originalData && (
              <div className="px-4 py-3 border-t border-edge flex flex-wrap items-center justify-between gap-2 bg-room/60">
                <div className="flex flex-wrap gap-1.5">
                  {(
                    [
                      ['original', 'Original'],
                      ['stego', 'Stego'],
                      ['diff', '255× Diff'],
                      ['plane-r', 'R-LSB'],
                      ['plane-g', 'G-LSB'],
                      ['plane-b', 'B-LSB'],
                    ] as [ViewMode, string][]
                  ).map(([m, label]) => (
                    <button
                      key={m}
                      type="button"
                      disabled={!stegoData && m !== 'original' && !m.startsWith('plane')}
                      onClick={() => setViewMode(m)}
                      className={`px-2 py-1 rounded border text-[11px] font-mono cursor-pointer disabled:opacity-35 ${
                        viewMode === m
                          ? 'border-safe bg-safe-soft text-safe'
                          : 'border-edge bg-tray text-dim hover:text-light'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <div className="flex items-center gap-3 font-mono text-[11px] text-mute tabular-nums">
                  <span>{originalData.width}×{originalData.height}</span>
                  <span>Cap: {fmtBytes(capacity)}</span>
                  {changedBits > 0 && <span className="text-safe">{changedBits.toLocaleString()} ch flipped</span>}
                </div>
              </div>
            )}
          </section>

          {/* Control Tray */}
          <section className="lg:col-span-5 rounded-lg border border-edge bg-tray p-4 sm:p-5 space-y-4">
            {tab === 'embed' ? (
              <>
                <div className="flex items-center justify-between">
                  <h2 className="text-sm font-semibold uppercase tracking-wider text-dim flex items-center gap-2">
                    <Layers className="w-4 h-4 text-safe" /> Payload Deck
                  </h2>
                  <div className="inline-flex rounded border border-edge bg-room p-0.5 text-xs">
                    <button
                      type="button"
                      onClick={() => setPayloadKind('text')}
                      className={`px-2.5 py-1 rounded-[3px] cursor-pointer ${payloadKind === 'text' ? 'bg-panel text-light' : 'text-mute'}`}
                    >
                      Text
                    </button>
                    <button
                      type="button"
                      onClick={() => setPayloadKind('file')}
                      className={`px-2.5 py-1 rounded-[3px] cursor-pointer ${payloadKind === 'file' ? 'bg-panel text-light' : 'text-mute'}`}
                    >
                      File
                    </button>
                  </div>
                </div>

                {payloadKind === 'text' ? (
                  <div className="space-y-1.5">
                    <label htmlFor="secret-msg" className="font-mono text-[11px] uppercase tracking-wider text-mute">
                      Secret Message
                    </label>
                    <textarea
                      id="secret-msg"
                      value={secretText}
                      onChange={(e) => setSecretText(e.target.value)}
                      rows={5}
                      placeholder="Write the message to conceal inside pixel LSBs..."
                      className="w-full rounded-md border border-edge bg-room px-3 py-2.5 font-mono text-sm text-light placeholder:text-mute focus:border-safe focus:outline-none resize-y"
                    />
                  </div>
                ) : (
                  <div>
                    <button
                      type="button"
                      onClick={() => secretFileRef.current?.click()}
                      className="w-full rounded-md border border-dashed border-edge-hi bg-room px-4 py-6 text-center hover:border-safe cursor-pointer"
                    >
                      <FileUp className="w-5 h-5 mx-auto text-safe mb-1.5" />
                      <p className="text-xs font-medium text-light">
                        {secretFile ? secretFile.name : 'Choose a file to conceal'}
                      </p>
                      <p className="font-mono text-[10px] text-mute mt-0.5">
                        {secretFile ? fmtBytes(secretFile.size) : 'Compressed with DEFLATE before embedding'}
                      </p>
                    </button>
                    <input
                      ref={secretFileRef}
                      type="file"
                      className="hidden"
                      onChange={(e) => setSecretFile(e.target.files?.[0] ?? null)}
                    />
                  </div>
                )}

                {/* Capacity meter */}
                <div className="space-y-1">
                  <div className="flex justify-between font-mono text-[11px] text-mute tabular-nums">
                    <span>Capacity usage (pre-compression)</span>
                    <span className={capPct > 100 ? 'text-red-400' : 'text-optic'}>
                      {fmtBytes(estPayload)} / {fmtBytes(capacity)}
                    </span>
                  </div>
                  <div className="h-1.5 rounded-full bg-room border border-edge overflow-hidden">
                    <div
                      className={`h-full transition-all ${capPct > 100 ? 'bg-red-500' : capPct > 70 ? 'bg-safe' : 'bg-optic'}`}
                      style={{ width: `${capPct}%` }}
                    />
                  </div>
                </div>

                {/* Optional AES-GCM passphrase */}
                <div className="space-y-1.5">
                  <label htmlFor="ss-pass" className="font-mono text-[11px] uppercase tracking-wider text-mute">
                    Optional AES-256-GCM Passphrase
                  </label>
                  <div className="relative">
                    <input
                      id="ss-pass"
                      type={showPass ? 'text' : 'password'}
                      value={passphrase}
                      onChange={(e) => setPassphrase(e.target.value)}
                      placeholder="Leave empty for unencrypted DEFLATE..."
                      className="w-full rounded-md border border-edge bg-room pl-3 pr-9 py-2 font-mono text-xs text-light placeholder:text-mute focus:border-safe focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPass((v) => !v)}
                      aria-label="Toggle passphrase visibility"
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-mute hover:text-light cursor-pointer"
                    >
                      {showPass ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                </div>

                <button
                  type="button"
                  disabled={busy || !originalData}
                  onClick={handleEmbed}
                  className="w-full inline-flex items-center justify-center gap-2 rounded-md bg-safe text-black font-semibold text-sm py-2.5 hover:brightness-110 cursor-pointer disabled:opacity-40"
                >
                  <Lock className="w-4 h-4" />
                  {busy ? 'Modulating pixel LSBs...' : 'Embed & Analyze'}
                </button>

                {stegoBlobUrl && (
                  <a
                    href={stegoBlobUrl}
                    download={`stego-${carrierName.replace(/\.[^.]+$/, '') || 'output'}.png`}
                    className="w-full inline-flex items-center justify-center gap-2 rounded-md border border-optic/50 bg-optic-soft text-optic font-semibold text-xs py-2.5 hover:brightness-110"
                  >
                    <Download className="w-4 h-4" />
                    Download Lossless PNG ({fmtBytes(payloadUsedBytes)} hidden)
                  </a>
                )}
              </>
            ) : (
              <>
                <div className="space-y-1">
                  <h2 className="text-sm font-semibold uppercase tracking-wider text-dim flex items-center gap-2">
                    <Unlock className="w-4 h-4 text-optic" /> Extract &amp; Verify
                  </h2>
                  <p className="text-xs text-mute">
                    Supports both legacy <code className="font-mono text-dim">STG1</code> text and new <code className="font-mono text-dim">STG2</code> file/text containers.
                  </p>
                </div>

                {detectedHeader && (
                  <div className="rounded-md border border-optic/30 bg-optic-soft p-3 font-mono text-xs text-cyan-200 space-y-0.5">
                    <div>Header: <strong>{detectedHeader.magic}</strong></div>
                    <div>Payload: {fmtBytes(detectedHeader.dataLength)}</div>
                    <div>Protection: {detectedHeader.isEncrypted ? 'AES-256-GCM encrypted' : 'Unencrypted DEFLATE'}</div>
                  </div>
                )}

                <div className="space-y-1.5">
                  <label htmlFor="ss-dec-pass" className="font-mono text-[11px] uppercase tracking-wider text-mute">
                    Decryption Passphrase
                  </label>
                  <input
                    id="ss-dec-pass"
                    type="password"
                    value={decodePass}
                    onChange={(e) => setDecodePass(e.target.value)}
                    placeholder="Required if payload is encrypted..."
                    className="w-full rounded-md border border-edge bg-room px-3 py-2 font-mono text-xs text-light placeholder:text-mute focus:border-optic focus:outline-none"
                  />
                </div>

                <button
                  type="button"
                  disabled={busy || !originalData}
                  onClick={handleExtract}
                  className="w-full inline-flex items-center justify-center gap-2 rounded-md bg-optic text-black font-semibold text-sm py-2.5 hover:brightness-110 cursor-pointer disabled:opacity-40"
                >
                  <Unlock className="w-4 h-4" />
                  {busy ? 'Reading bit-stream...' : 'Extract Payload'}
                </button>

                {extracted && extracted.kind === 'text' && (
                  <div className="space-y-2 pt-2 border-t border-edge">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-[11px] uppercase tracking-wider text-optic">
                        Decoded Message ({extracted.magic})
                      </span>
                      <button
                        type="button"
                        onClick={async () => {
                          await navigator.clipboard.writeText(strFromU8(extracted.bytes));
                          setCopied(true);
                          window.setTimeout(() => setCopied(false), 1500);
                        }}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded border border-edge bg-panel text-[11px] font-mono cursor-pointer"
                      >
                        {copied ? <Check className="w-3 h-3 text-optic" /> : <Copy className="w-3 h-3" />}
                        {copied ? 'Copied' : 'Copy'}
                      </button>
                    </div>
                    <pre className="rounded-md border border-edge bg-room p-3 font-mono text-xs text-light whitespace-pre-wrap break-words max-h-56 overflow-y-auto">
                      {strFromU8(extracted.bytes)}
                    </pre>
                  </div>
                )}

                {extracted && extracted.kind === 'file' && (
                  <div className="space-y-2 pt-2 border-t border-edge">
                    <div className="font-mono text-xs text-light">
                      Hidden file: <strong>{extracted.filename}</strong> ({fmtBytes(extracted.bytes.length)})
                    </div>
                    <button
                      type="button"
                      onClick={downloadExtractedFile}
                      className="w-full inline-flex items-center justify-center gap-2 rounded-md border border-optic/50 bg-optic-soft text-optic text-xs font-semibold py-2.5 cursor-pointer"
                    >
                      <Download className="w-4 h-4" /> Download {extracted.filename}
                    </button>
                  </div>
                )}
              </>
            )}
          </section>
        </div>
      </main>

      <footer className="border-t border-edge bg-tray/70 py-3.5 px-4 text-center font-mono text-[11px] text-mute">
        SteganoSafe · Hexaro Suite · Remember: messaging apps compress PNG → JPEG and strip LSB payloads
      </footer>
    </div>
  );
}
