'use strict';
/*
 * A.R.G.U.S. Immagini & Privacy — logica pura locale (browser + test Node).
 * Solo rilevamento generico per oscuramento privacy: NIENTE riconoscimento
 * facciale identificativo, template biometrici o confronto volto-nome.
 * Nessun upload: elaborazione Canvas/File API nel browser dell'utente.
 */
(function (root) {
  function clampRect(rect, width, height) {
    const x = Math.max(0, Math.min(width, Number(rect.x) || 0));
    const y = Math.max(0, Math.min(height, Number(rect.y) || 0));
    const w = Math.max(0, Math.min(width - x, Number(rect.width) || 0));
    const h = Math.max(0, Math.min(height - y, Number(rect.height) || 0));
    return { x, y, width: w, height: h };
  }
  /* dHash 64 bit da matrice grayscale 9x8 (valori 0-255, row-major). */
  function dHashFromGray(gray, width = 9, height = 8) {
    if (!gray || gray.length < width * height) return null;
    let bits = '';
    for (let y = 0; y < height; y += 1) {
      for (let x = 0; x < width - 1; x += 1) {
        bits += gray[y * width + x] > gray[y * width + x + 1] ? '1' : '0';
      }
    }
    let hex = '';
    for (let i = 0; i < bits.length; i += 4) {
      hex += parseInt(bits.slice(i, i + 4), 2).toString(16);
    }
    return hex.padStart(16, '0');
  }
  function hammingDistanceHex(a, b) {
    const x = String(a || '').toLowerCase();
    const y = String(b || '').toLowerCase();
    if (!/^[0-9a-f]+$/.test(x) || x.length !== y.length) return null;
    let dist = 0;
    for (let i = 0; i < x.length; i += 1) {
      let v = parseInt(x[i], 16) ^ parseInt(y[i], 16);
      while (v) { dist += v & 1; v >>= 1; }
    }
    return dist;
  }

  /* Parser EXIF minimale JPEG APP1/TIFF, senza dipendenze.
     Legge solo: marca, modello, date, GPS (se presente).
     Qualsiasi errore = present:false con motivo onesto. */
  function parseExifJpeg(buffer) {
    try {
      const view = buffer instanceof DataView
        ? buffer
        : new DataView(buffer instanceof ArrayBuffer ? buffer : new Uint8Array(buffer).buffer);
      if (view.byteLength < 4 || view.getUint16(0) !== 0xffd8) {
        return { present: false, error: 'Non e un JPEG (manca SOI FFD8).' };
      }
      let offset = 2;
      let tiffStart = -1;
      while (offset + 4 <= view.byteLength) {
        const marker = view.getUint16(offset);
        if ((marker & 0xff00) !== 0xff00) break;
        const size = view.getUint16(offset + 2);
        if (size < 2) break;
        if (marker === 0xffe1 && offset + 10 <= view.byteLength
          && view.getUint32(offset + 4) === 0x45786966 // "Exif"
          && view.getUint16(offset + 8) === 0x0000) {
          tiffStart = offset + 10;
          break;
        }
        if (marker === 0xffda) break; // SOS: dati immagine
        offset += 2 + size;
      }
      if (tiffStart < 0) return { present: false, error: 'Nessun segmento EXIF APP1 nel JPEG.' };
      const endianMark = view.getUint16(tiffStart);
      const little = endianMark === 0x4949; // II
      if (!little && endianMark !== 0x4d4d) return { present: false, error: 'Ordine byte TIFF non riconosciuto.' };
      const u16 = (o) => view.getUint16(tiffStart + o, little);
      const u32 = (o) => view.getUint32(tiffStart + o, little);
      if (u16(2) !== 42) return { present: false, error: 'Magic TIFF non valido.' };
      const typeSizes = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8 };
      function readValue(entryOffset, type, count) {
        const size = (typeSizes[type] || 1) * count;
        const valueOffset = size <= 4 ? entryOffset + 8 : u32(entryOffset + 8);
        const abs = tiffStart + valueOffset;
        if (abs < 0 || abs + size > view.byteLength) return null;
        if (type === 2) { // ASCII
          let s = '';
          for (let i = 0; i < count; i += 1) {
            const c = view.getUint8(abs + i);
            if (!c) break;
            s += String.fromCharCode(c);
          }
          return s.trim();
        }
        if (type === 3) return view.getUint16(abs, little);
        if (type === 4 || type === 9) return view.getUint32(abs, little);
        if (type === 5 || type === 10) { // RATIONAL / SRATIONAL (array)
          const out = [];
          for (let i = 0; i < count; i += 1) {
            const num = view.getUint32(abs + i * 8, little);
            const den = view.getUint32(abs + i * 8 + 4, little);
            out.push(den ? num / den : 0);
          }
          return out;
        }
        return null;
      }
      function readIfd(ifdOffset) {
        const tags = {};
        if (!ifdOffset || tiffStart + ifdOffset + 2 > view.byteLength) return tags;
        const count = u16(ifdOffset);
        for (let i = 0; i < count; i += 1) {
          const entry = ifdOffset + 2 + i * 12;
          if (tiffStart + entry + 12 > view.byteLength) break;
          const tag = u16(entry);
          const type = u16(entry + 2);
          const n = u32(entry + 4);
          tags[tag] = readValue(entry, type, n);
        }
        return tags;
      }
      const ifd0 = readIfd(u32(4));
      const exifIfd = ifd0[0x8769] ? readIfd(ifd0[0x8769]) : {};
      const gpsIfd = ifd0[0x8825] ? readIfd(ifd0[0x8825]) : {};
      let gps = null;
      const dms = (arr) => (Array.isArray(arr) && arr.length >= 3
        ? arr[0] + arr[1] / 60 + arr[2] / 3600 : null);
      const lat = dms(gpsIfd[2]);
      const lon = dms(gpsIfd[4]);
      if (lat !== null && lon !== null) {
        gps = {
          lat: (String(gpsIfd[1] || 'N').toUpperCase() === 'S' ? -lat : lat),
          lon: (String(gpsIfd[3] || 'E').toUpperCase() === 'W' ? -lon : lon),
        };
      }
      return {
        present: true,
        make: ifd0[0x010f] || null,
        model: ifd0[0x0110] || null,
        dateTime: ifd0[0x0132] || null,
        dateTimeOriginal: exifIfd[0x9003] || null,
        gps,
        error: null,
      };
    } catch (err) {
      return { present: false, error: `Parsing EXIF fallito: ${String(err && err.message || err)}` };
    }
  }

  const api = { clampRect, dHashFromGray, hammingDistanceHex, parseExifJpeg };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.ArgusImagePrivacy = api;
})(typeof window !== 'undefined' ? window : globalThis);
