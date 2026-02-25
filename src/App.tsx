import React, { useState, useRef, useCallback } from 'react';
import { 
  Shield, 
  Lock, 
  Unlock, 
  Image as ImageIcon, 
  FileUp, 
  Download, 
  AlertCircle, 
  CheckCircle2,
  Loader2,
  Type,
  FileText,
  Trash2,
  Info
} from 'lucide-react';
import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';
import { strToU8, strFromU8 } from 'fflate';
import * as steganography from './utils/steganography';
import * as cryptoUtils from './utils/crypto';

function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

type Tab = 'encode' | 'decode';

export default function App() {
  const [activeTab, setActiveTab] = useState<Tab>('encode');
  const [isProcessing, setIsProcessing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  // Encode State
  const [imageFile, setImageFile] = useState<File | null>(null);
  const [imagePreview, setImagePreview] = useState<string | null>(null);
  const [secretType, setSecretType] = useState<'text' | 'file'>('text');
  const [secretText, setSecretText] = useState('');
  const [secretFile, setSecretFile] = useState<File | null>(null);
  const [passphrase, setPassphrase] = useState('');
  const [capacityInfo, setCapacityInfo] = useState<{ capacity: number; required: number } | null>(null);

  // Decode State
  const [decodeImage, setDecodeImage] = useState<File | null>(null);
  const [decodePreview, setDecodePreview] = useState<string | null>(null);
  const [decodePassphrase, setDecodePassphrase] = useState('');
  const [decodedData, setDecodedData] = useState<{ text?: string; file?: { name: string; data: Uint8Array } } | null>(null);

  const canvasRef = useRef<HTMLCanvasElement>(null);

  const resetState = () => {
    setError(null);
    setSuccess(null);
    setDecodedData(null);
  };

  const handleImageUpload = (e: React.ChangeEvent<HTMLInputElement>, type: 'encode' | 'decode') => {
    const file = e.target.files?.[0];
    if (!file) return;

    if (!['image/png', 'image/bmp'].includes(file.type)) {
      setError('Only PNG and BMP files are supported for lossless steganography.');
      return;
    }

    const reader = new FileReader();
    reader.onload = (event) => {
      const url = event.target?.result as string;
      if (type === 'encode') {
        setImageFile(file);
        setImagePreview(url);
        calculateCapacity(url, secretType === 'text' ? strToU8(secretText) : null);
      } else {
        setDecodeImage(file);
        setDecodePreview(url);
      }
    };
    reader.readAsDataURL(file);
    resetState();
  };

  const calculateCapacity = async (imageUrl: string, dataToHide: Uint8Array | null) => {
    const img = new Image();
    img.src = imageUrl;
    await img.decode();
    const capacity = steganography.getCapacity(img.width, img.height);
    const required = dataToHide ? dataToHide.length + 32 : 0; // Rough estimate including headers
    setCapacityInfo({ capacity, required });
  };

  const handleSecretFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      setSecretFile(file);
      if (imagePreview) {
        // Re-calculate capacity if we have an image
        const reader = new FileReader();
        reader.onload = (event) => {
          const data = new Uint8Array(event.target?.result as ArrayBuffer);
          calculateCapacity(imagePreview, data);
        };
        reader.readAsArrayBuffer(file);
      }
    }
  };

  const handleEncode = async () => {
    if (!imageFile || (!secretText && !secretFile)) {
      setError('Please provide both an image and secret data.');
      return;
    }

    setIsProcessing(true);
    setError(null);
    setSuccess(null);

    try {
      const img = new Image();
      img.src = imagePreview!;
      await img.decode();

      const canvas = canvasRef.current!;
      canvas.width = img.width;
      canvas.height = img.height;
      const ctx = canvas.getContext('2d', { willReadFrequently: true })!;
      ctx.drawImage(img, 0, 0);
      const imageData = ctx.getImageData(0, 0, img.width, img.height);

      let rawData: Uint8Array;
      if (secretType === 'text') {
        rawData = strToU8(JSON.stringify({ type: 'text', content: secretText }));
      } else {
        const fileBuffer = await secretFile!.arrayBuffer();
        rawData = strToU8(JSON.stringify({ 
          type: 'file', 
          name: secretFile!.name, 
          content: Array.from(new Uint8Array(fileBuffer)) 
        }));
      }

      // 1. Compress first for efficiency
      const compressed = steganography.compressData(rawData);

      let dataToHide: Uint8Array;
      if (passphrase) {
        // 2. Encrypt the compressed data
        const encryptedBlob = await cryptoUtils.encryptData(compressed, passphrase);
        dataToHide = steganography.prepareData(encryptedBlob, true);
      } else {
        dataToHide = steganography.prepareData(compressed, false);
      }

      if (dataToHide.length > steganography.getCapacity(img.width, img.height)) {
        throw new Error('Data is too large for this image. Try a larger image or less data.');
      }

      steganography.encodeLSB(imageData, dataToHide);
      ctx.putImageData(imageData, 0, 0);

      const downloadUrl = canvas.toDataURL('image/png');
      const link = document.createElement('a');
      link.href = downloadUrl;
      link.download = `stegano_${Date.now()}.png`;
      link.click();

      setSuccess('Image processed and downloaded successfully!');
    } catch (err: any) {
      setError(err.message || 'An error occurred during encoding.');
    } finally {
      setIsProcessing(false);
    }
  };

  const handleDecode = async () => {
    if (!decodeImage) {
      setError('Please upload an image to decode.');
      return;
    }

    setIsProcessing(true);
    setError(null);
    setDecodedData(null);

    try {
      const img = new Image();
      img.src = decodePreview!;
      await img.decode();

      const canvas = canvasRef.current!;
      canvas.width = img.width;
      canvas.height = img.height;
      const ctx = canvas.getContext('2d', { willReadFrequently: true })!;
      ctx.drawImage(img, 0, 0);
      const imageData = ctx.getImageData(0, 0, img.width, img.height);

      const preparedData = steganography.decodeLSB(imageData);
      if (!preparedData) {
        throw new Error('No hidden data found or invalid format.');
      }

      const { dataBlob, isEncrypted } = steganography.extractFromPrepared(preparedData);
      
      let compressedData: Uint8Array;
      if (isEncrypted) {
        if (!decodePassphrase) {
          throw new Error('This data is encrypted. Please provide the passphrase.');
        }
        compressedData = await cryptoUtils.decryptData(dataBlob, decodePassphrase);
      } else {
        compressedData = dataBlob;
      }

      const rawData = steganography.decompressData(compressedData);
      const result = JSON.parse(strFromU8(rawData));
      if (result.type === 'text') {
        setDecodedData({ text: result.content });
      } else {
        setDecodedData({ file: { name: result.name, data: new Uint8Array(result.content) } });
      }
      setSuccess('Data extracted successfully!');
    } catch (err: any) {
      setError(err.message || 'An error occurred during decoding.');
    } finally {
      setIsProcessing(false);
    }
  };

  const downloadDecodedFile = () => {
    if (decodedData?.file) {
      const blob = new Blob([decodedData.file.data]);
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = decodedData.file.name;
      link.click();
      URL.revokeObjectURL(url);
    }
  };

  return (
    <div className="min-h-screen flex flex-col bg-zinc-950 text-zinc-100 font-sans selection:bg-emerald-500/30">
      {/* Header */}
      <header className="border-b border-zinc-800 bg-zinc-900/50 backdrop-blur-xl sticky top-0 z-50">
        <div className="max-w-5xl mx-auto px-4 h-16 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className="w-8 h-8 bg-emerald-500 rounded-lg flex items-center justify-center shadow-lg shadow-emerald-500/20">
              <Shield className="w-5 h-5 text-zinc-950" />
            </div>
            <h1 className="text-xl font-bold tracking-tight bg-gradient-to-r from-white to-zinc-400 bg-clip-text text-transparent">
              Steganosafe | hide info in images
            </h1>
          </div>
          <nav className="flex bg-zinc-800/50 p-1 rounded-xl border border-zinc-700/50">
            <button
              onClick={() => { setActiveTab('encode'); resetState(); }}
              className={cn(
                "px-4 py-1.5 rounded-lg text-sm font-medium transition-all duration-200",
                activeTab === 'encode' ? "bg-emerald-500 text-zinc-950 shadow-md" : "text-zinc-400 hover:text-zinc-200"
              )}
            >
              Encode
            </button>
            <button
              onClick={() => { setActiveTab('decode'); resetState(); }}
              className={cn(
                "px-4 py-1.5 rounded-lg text-sm font-medium transition-all duration-200",
                activeTab === 'decode' ? "bg-emerald-500 text-zinc-950 shadow-md" : "text-zinc-400 hover:text-zinc-200"
              )}
            >
              Decode
            </button>
          </nav>
        </div>
      </header>

      <main className="max-w-5xl mx-auto px-4 py-8 md:py-12">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-8">
          
          {/* Left Column: Inputs */}
          <div className="lg:col-span-7 space-y-6">
            <section className="bg-zinc-900 border border-zinc-800 rounded-2xl p-6 shadow-xl">
              <h2 className="text-lg font-semibold mb-4 flex items-center gap-2">
                <ImageIcon className="w-5 h-5 text-emerald-400" />
                {activeTab === 'encode' ? 'Cover Image' : 'Source Image'}
              </h2>
              
              <div 
                className={cn(
                  "relative group border-2 border-dashed rounded-xl transition-all duration-300 flex flex-col items-center justify-center p-8 text-center cursor-pointer",
                  (activeTab === 'encode' ? imagePreview : decodePreview) 
                    ? "border-emerald-500/50 bg-emerald-500/5" 
                    : "border-zinc-700 hover:border-zinc-500 bg-zinc-800/30"
                )}
                onClick={() => document.getElementById(activeTab === 'encode' ? 'img-upload' : 'decode-upload')?.click()}
              >
                {(activeTab === 'encode' ? imagePreview : decodePreview) ? (
                  <div className="relative w-full aspect-video rounded-lg overflow-hidden border border-zinc-700">
                    <img 
                      src={(activeTab === 'encode' ? imagePreview : decodePreview)!} 
                      className="w-full h-full object-contain"
                      alt="Preview"
                    />
                    <div className="absolute inset-0 bg-black/40 opacity-0 group-hover:opacity-100 transition-opacity flex items-center justify-center">
                      <p className="text-sm font-medium text-white flex items-center gap-2">
                        <FileUp className="w-4 h-4" /> Change Image
                      </p>
                    </div>
                  </div>
                ) : (
                  <>
                    <div className="w-12 h-12 rounded-full bg-zinc-800 flex items-center justify-center mb-4 group-hover:scale-110 transition-transform">
                      <FileUp className="w-6 h-6 text-zinc-400" />
                    </div>
                    <p className="text-sm font-medium text-zinc-300">Click or drag to upload</p>
                    <p className="text-xs text-zinc-500 mt-1">PNG or BMP only (Lossless)</p>
                  </>
                )}
                <input 
                  id={activeTab === 'encode' ? 'img-upload' : 'decode-upload'}
                  type="file" 
                  className="hidden" 
                  accept=".png,.bmp"
                  onChange={(e) => handleImageUpload(e, activeTab)}
                />
              </div>

              {activeTab === 'encode' && capacityInfo && (
                <div className="mt-4 p-3 bg-zinc-800/50 rounded-lg border border-zinc-700 flex items-center justify-between">
                  <div className="flex items-center gap-2 text-xs text-zinc-400">
                    <Info className="w-4 h-4" />
                    <span>Max Capacity: <span className="text-zinc-200">{(capacityInfo.capacity / 1024).toFixed(1)} KB</span></span>
                  </div>
                  {capacityInfo.required > 0 && (
                    <div className={cn(
                      "text-xs font-medium",
                      capacityInfo.required > capacityInfo.capacity ? "text-red-400" : "text-emerald-400"
                    )}>
                      {((capacityInfo.required / capacityInfo.capacity) * 100).toFixed(1)}% Used
                    </div>
                  )}
                </div>
              )}
            </section>

            {activeTab === 'encode' ? (
              <section className="bg-zinc-900 border border-zinc-800 rounded-2xl p-6 shadow-xl space-y-6">
                <div className="flex items-center justify-between">
                  <h2 className="text-lg font-semibold flex items-center gap-2">
                    <Lock className="w-5 h-5 text-emerald-400" />
                    Secret Data
                  </h2>
                  <div className="flex bg-zinc-800 p-1 rounded-lg">
                    <button 
                      onClick={() => setSecretType('text')}
                      className={cn(
                        "px-3 py-1 rounded-md text-xs font-medium transition-all",
                        secretType === 'text' ? "bg-zinc-700 text-white" : "text-zinc-500 hover:text-zinc-300"
                      )}
                    >
                      <Type className="w-3.5 h-3.5 inline mr-1.5" /> Text
                    </button>
                    <button 
                      onClick={() => setSecretType('file')}
                      className={cn(
                        "px-3 py-1 rounded-md text-xs font-medium transition-all",
                        secretType === 'file' ? "bg-zinc-700 text-white" : "text-zinc-500 hover:text-zinc-300"
                      )}
                    >
                      <FileText className="w-3.5 h-3.5 inline mr-1.5" /> File
                    </button>
                  </div>
                </div>

                {secretType === 'text' ? (
                  <textarea
                    value={secretText}
                    onChange={(e) => {
                      setSecretText(e.target.value);
                      if (imagePreview) calculateCapacity(imagePreview, strToU8(e.target.value));
                    }}
                    placeholder="Enter your secret message here..."
                    className="w-full h-32 bg-zinc-800 border border-zinc-700 rounded-xl p-4 text-sm focus:ring-2 focus:ring-emerald-500/20 focus:border-emerald-500 outline-none transition-all resize-none"
                  />
                ) : (
                  <div className="space-y-4">
                    <div 
                      className={cn(
                        "border-2 border-dashed rounded-xl p-6 text-center cursor-pointer transition-all",
                        secretFile ? "border-emerald-500/50 bg-emerald-500/5" : "border-zinc-700 hover:border-zinc-600 bg-zinc-800/30"
                      )}
                      onClick={() => document.getElementById('secret-file-upload')?.click()}
                    >
                      {secretFile ? (
                        <div className="flex items-center justify-center gap-3">
                          <FileText className="w-8 h-8 text-emerald-400" />
                          <div className="text-left">
                            <p className="text-sm font-medium text-zinc-200">{secretFile.name}</p>
                            <p className="text-xs text-zinc-500">{(secretFile.size / 1024).toFixed(1)} KB</p>
                          </div>
                          <button 
                            onClick={(e) => { e.stopPropagation(); setSecretFile(null); }}
                            className="ml-4 p-2 hover:bg-red-500/10 rounded-lg text-zinc-500 hover:text-red-400 transition-colors"
                          >
                            <Trash2 className="w-4 h-4" />
                          </button>
                        </div>
                      ) : (
                        <div className="flex flex-col items-center">
                          <FileUp className="w-6 h-6 text-zinc-500 mb-2" />
                          <p className="text-sm text-zinc-400">Upload any small file</p>
                        </div>
                      )}
                      <input 
                        id="secret-file-upload"
                        type="file" 
                        className="hidden" 
                        onChange={handleSecretFileChange}
                      />
                    </div>
                  </div>
                )}

                <div className="space-y-2">
                  <label className="text-sm font-medium text-zinc-400 flex items-center gap-2">
                    <Shield className="w-4 h-4" />
                    Passphrase (Optional Encryption)
                  </label>
                  <input
                    type="password"
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                    placeholder="Leave blank for no encryption"
                    className="w-full bg-zinc-800 border border-zinc-700 rounded-xl px-4 py-3 text-sm focus:ring-2 focus:ring-emerald-500/20 focus:border-emerald-500 outline-none transition-all"
                  />
                </div>
              </section>
            ) : (
              <section className="bg-zinc-900 border border-zinc-800 rounded-2xl p-6 shadow-xl space-y-4">
                <h2 className="text-lg font-semibold flex items-center gap-2">
                  <Unlock className="w-5 h-5 text-emerald-400" />
                  Extraction Key
                </h2>
                <div className="space-y-2">
                  <label className="text-sm font-medium text-zinc-400">Passphrase</label>
                  <input
                    type="password"
                    value={decodePassphrase}
                    onChange={(e) => setDecodePassphrase(e.target.value)}
                    placeholder="Enter passphrase if data is encrypted"
                    className="w-full bg-zinc-800 border border-zinc-700 rounded-xl px-4 py-3 text-sm focus:ring-2 focus:ring-emerald-500/20 focus:border-emerald-500 outline-none transition-all"
                  />
                </div>
              </section>
            )}
          </div>

          {/* Right Column: Actions & Results */}
          <div className="lg:col-span-5 space-y-6">
            <div className="sticky top-24 space-y-6">
              <button
                onClick={activeTab === 'encode' ? handleEncode : handleDecode}
                disabled={isProcessing || (activeTab === 'encode' ? !imageFile : !decodeImage)}
                className={cn(
                  "w-full py-4 rounded-2xl font-bold text-lg flex items-center justify-center gap-3 transition-all shadow-lg",
                  isProcessing 
                    ? "bg-zinc-800 text-zinc-500 cursor-not-allowed" 
                    : "bg-emerald-500 text-zinc-950 hover:bg-emerald-400 active:scale-[0.98] shadow-emerald-500/20"
                )}
              >
                {isProcessing ? (
                  <>
                    <Loader2 className="w-6 h-6 animate-spin" />
                    Processing...
                  </>
                ) : (
                  <>
                    {activeTab === 'encode' ? <Lock className="w-6 h-6" /> : <Unlock className="w-6 h-6" />}
                    {activeTab === 'encode' ? 'Hide Secret Data' : 'Extract Secret Data'}
                  </>
                )}
              </button>

              {error && (
                <div className="p-4 bg-red-500/10 border border-red-500/20 rounded-2xl flex gap-3 animate-in fade-in slide-in-from-top-2">
                  <AlertCircle className="w-5 h-5 text-red-400 shrink-0" />
                  <p className="text-sm text-red-200">{error}</p>
                </div>
              )}

              {success && (
                <div className="p-4 bg-emerald-500/10 border border-emerald-500/20 rounded-2xl flex gap-3 animate-in fade-in slide-in-from-top-2">
                  <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />
                  <p className="text-sm text-emerald-200">{success}</p>
                </div>
              )}

              {decodedData && (
                <div className="bg-zinc-900 border border-zinc-800 rounded-2xl p-6 shadow-xl animate-in fade-in zoom-in-95">
                  <h3 className="text-sm font-semibold text-zinc-400 uppercase tracking-wider mb-4">Extracted Result</h3>
                  {decodedData.text ? (
                    <div className="bg-zinc-800 rounded-xl p-4 border border-zinc-700">
                      <p className="text-sm text-zinc-200 whitespace-pre-wrap break-words">{decodedData.text}</p>
                    </div>
                  ) : (
                    <div className="flex items-center justify-between bg-zinc-800 rounded-xl p-4 border border-zinc-700">
                      <div className="flex items-center gap-3">
                        <FileText className="w-8 h-8 text-emerald-400" />
                        <div>
                          <p className="text-sm font-medium text-zinc-200">{decodedData.file?.name}</p>
                          <p className="text-xs text-zinc-500">{(decodedData.file!.data.length / 1024).toFixed(1)} KB</p>
                        </div>
                      </div>
                      <button 
                        onClick={downloadDecodedFile}
                        className="p-3 bg-emerald-500 text-zinc-950 rounded-lg hover:bg-emerald-400 transition-colors"
                      >
                        <Download className="w-5 h-5" />
                      </button>
                    </div>
                  )}
                </div>
              )}

              <div className="p-6 bg-zinc-900/50 border border-zinc-800 rounded-2xl">
                <h4 className="text-xs font-bold text-zinc-500 uppercase tracking-widest mb-3">Privacy First</h4>
                <p className="text-xs text-zinc-400 leading-relaxed">
                  All processing happens locally in your browser. Your images and secret data never leave your device. We use AES-GCM encryption and PBKDF2 key derivation for maximum security.
                </p>
              </div>
            </div>
          </div>
        </div>
      </main>

      {/* Hidden Canvas for Processing */}
      <canvas ref={canvasRef} className="hidden" />
      
      <footer className="w-full max-w-5xl mx-auto px-4 py-8 border-t border-zinc-800 text-center mt-auto">
        <p className="text-xs text-zinc-500">
          &copy; {new Date().getFullYear()} SteganoSafe. Built with precision and privacy in mind.
        </p>
        <p className="text-[10px] text-zinc-600 mt-1 uppercase tracking-widest font-medium">
          Made by osayuki
        </p>
      </footer>
    </div>
  );
}
