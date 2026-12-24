'use strict';
/* Genera docs/ARGUS-manuale-1.2.pdf da docs/manuale.md senza dipendenze.
   PDF con testo selezionabile, font standard Helvetica, pagine numerate. */
const fs = require('node:fs');
const path = require('node:path');

const SRC = path.join(__dirname, '..', 'docs', 'manuale.md');
const OUT = path.join(__dirname, '..', 'docs', 'ARGUS-manuale-1.2.pdf');
const PAGE_W = 595; const PAGE_H = 842; // A4
const MARGIN = 54; const TOP = 770; const BOTTOM = 64;

function toWinAnsi(text) {
  return String(text)
    .replace(/[‘’]/g, "'").replace(/[“”]/g, '"')
    .replace(/[–—]/g, '-').replace(/…/g, '...')
    .replace(/•/g, '-').replace(/\u00a0/g, ' ');
}
function escapePdf(text) {
  return toWinAnsi(text).replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
}
function wrap(text, maxChars) {
  const words = toWinAnsi(text).split(/\s+/).filter(Boolean);
  const lines = [];
  let line = '';
  for (const word of words) {
    if (word.length > maxChars) {
      if (line) { lines.push(line); line = ''; }
      for (let i = 0; i < word.length; i += maxChars) lines.push(word.slice(i, i + maxChars));
      continue;
    }
    if ((line + ' ' + word).trim().length > maxChars) { lines.push(line); line = word; }
    else line = (line + ' ' + word).trim();
  }
  if (line) lines.push(line);
  return lines.length ? lines : [''];
}

function parseBlocks(md) {
  const blocks = [];
  let para = [];
  const flush = () => { if (para.length) { blocks.push({ type: 'p', text: para.join(' ') }); para = []; } };
  for (const raw of md.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) { flush(); continue; }
    if (line.startsWith('# ')) { flush(); blocks.push({ type: 'h1', text: line.slice(2) }); }
    else if (line.startsWith('## ')) { flush(); blocks.push({ type: 'h2', text: line.slice(3) }); }
    else if (line.startsWith('- ')) { flush(); blocks.push({ type: 'li', text: line.slice(2) }); }
    else para.push(line);
  }
  flush();
  return blocks;
}

function layout(blocks) {
  const pages = [[]]; // pagina 1: copertina gestita a parte
  let page = [];
  let y = TOP;
  const newPage = () => { pages.push(page); page = []; y = TOP; };
  const put = (text, font, size, x, leading, color) => {
    if (y - leading < BOTTOM) newPage();
    page.push({ text, font, size, x, y, color });
    y -= leading;
  };
  for (const block of blocks.slice(2)) { // salta titolo+sottotitolo copertina
    if (block.type === 'h1') {
      y -= 14;
      if (y < BOTTOM + 90) newPage();
      for (const line of wrap(block.text, 52)) put(line, 'F2', 16, MARGIN, 21, '0.02 0.35 0.55');
      y -= 4;
    } else if (block.type === 'h2') {
      for (const line of wrap(block.text, 68)) put(line, 'F2', 12.5, MARGIN, 17, '0.02 0.35 0.55');
    } else if (block.type === 'li') {
      const lines = wrap(block.text, 88);
      lines.forEach((line, i) => put(i === 0 ? `- ${line}` : `  ${line}`, 'F1', 10.5, MARGIN + 10, 15, '0.12 0.12 0.14'));
    } else {
      for (const line of wrap(block.text, 92)) put(line, 'F1', 10.5, MARGIN, 15, '0.12 0.12 0.14');
      y -= 5;
    }
  }
  pages.push(page);
  return pages;
}

function coverStream() {
  const lines = [
    '0.02 0.10 0.18 rg 0 0 595 842 re f',
    '0 0.83 1 rg 54 640 487 3 re f',
    'BT /F2 44 Tf 1 1 1 rg 54 700 Td (A.R.G.U.S.) Tj ET',
    'BT /F1 15 Tf 0.65 0.9 1 rg 54 668 Td (Advanced Research & Global Understanding System) Tj ET',
    'BT /F2 24 Tf 1 1 1 rg 54 560 Td (Manuale d\\u0027istruzioni) Tj ET'.replace('\\u0027', "'"),
    'BT /F1 13 Tf 0.85 0.92 0.97 rg 54 528 Td (Versione 1.2.1 - 24 dicembre 2026) Tj ET',
    'BT /F1 12 Tf 0.85 0.92 0.97 rg 54 478 Td (Workstation OSINT lecita e verificabile.) Tj ET',
    'BT /F1 12 Tf 0.85 0.92 0.97 rg 54 458 Td (Barra Omni, back office, chiavi API, utenti,) Tj ET',
    'BT /F1 12 Tf 0.85 0.92 0.97 rg 54 438 Td (database PostgreSQL/MySQL e tutti i moduli.) Tj ET',
    'BT /F1 11 Tf 0.65 0.9 1 rg 54 120 Td (Solo fonti pubbliche, ufficiali o autorizzate.) Tj ET',
    'BT /F1 11 Tf 0.65 0.9 1 rg 54 100 Td (Niente doxxing, fughe dati, profili privati o biometria.) Tj ET',
  ];
  return lines.join('\n');
}
function pageStream(items, pageNum, total) {
  const out = [
    'BT /F2 9 Tf 0.02 0.35 0.55 rg 54 800 Td (A.R.G.U.S. - Manuale 1.2.1) Tj ET',
    '0 0.83 1 rg 54 792 487 1.5 re f',
  ];
  for (const item of items) {
    out.push(`BT /${item.font} ${item.size} Tf ${item.color} rg ${item.x} ${Math.round(item.y)} Td (${escapePdf(item.text)}) Tj ET`);
  }
  out.push(`BT /F1 9 Tf 0.4 0.4 0.45 rg 470 36 Td (Pagina ${pageNum} di ${total}) Tj ET`);
  return out.join('\n');
}

function buildPdf(md) {
  const blocks = parseBlocks(md);
  const pages = layout(blocks);
  const total = pages.length;
  const streams = pages.map((items, i) => (i === 0
    ? `${coverStream()}\nBT /F1 9 Tf 0.65 0.9 1 rg 470 36 Td (Pagina 1 di ${total}) Tj ET`
    : pageStream(items, i + 1, total)));
  const objects = [];
  const add = (body) => { objects.push(body); return objects.length; };
  const font1 = add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>');
  const font2 = add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>');
  const pageIds = [];
  const contentIds = streams.map((stream) => {
    const buf = Buffer.from(stream, 'latin1');
    return add(`<< /Length ${buf.length} >>\nstream\n${stream}\nendstream`);
  });
  // pages root placeholder id calcolato dopo
  const pagesId = objects.length + streams.length + 1;
  streams.forEach((_, i) => {
    pageIds.push(add(`<< /Type /Page /Parent ${pagesId} 0 R /MediaBox [0 0 ${PAGE_W} ${PAGE_H}] `
      + `/Resources << /Font << /F1 ${font1} 0 R /F2 ${font2} 0 R >> >> /Contents ${contentIds[i]} 0 R >>`));
  });
  const actualPagesId = add(`<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${pageIds.length} >>`);
  const catalogId = add(`<< /Type /Catalog /Pages ${actualPagesId} 0 R >>`);
  const infoId = add('<< /Title (A.R.G.U.S. - Manuale d\'istruzioni 1.2.1) /Author (ARGUS) /Subject (Advanced Research & Global Understanding System) >>');

  let pdf = '%PDF-1.4\n';
  const offsets = [0];
  objects.forEach((body, i) => {
    offsets.push(Buffer.byteLength(pdf, 'latin1'));
    pdf += `${i + 1} 0 obj\n${body}\nendobj\n`;
  });
  const xrefAt = Buffer.byteLength(pdf, 'latin1');
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i <= objects.length; i += 1) {
    pdf += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root ${catalogId} 0 R /Info ${infoId} 0 R >>\nstartxref\n${xrefAt}\n%%EOF\n`;
  return { buffer: Buffer.from(pdf, 'latin1'), pages: total };
}

if (require.main === module) {
  const md = fs.readFileSync(SRC, 'utf8');
  const { buffer, pages } = buildPdf(md);
  fs.writeFileSync(OUT, buffer);
  console.log(`Manuale generato: ${OUT} (${pages} pagine, ${buffer.length} byte)`);
}
module.exports = { buildPdf, parseBlocks, wrap };
