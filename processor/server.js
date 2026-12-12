import express from 'express';
import { createReadStream, createWriteStream, unlinkSync, existsSync, mkdirSync } from 'fs';
import { readFile, writeFile, unlink, stat, open as openFile } from 'fs/promises';
import { createDecipheriv, createCipheriv, randomUUID, randomBytes, createHash, timingSafeEqual } from 'crypto';
import { join } from 'path';
import { pipeline } from 'stream/promises';
import { Readable, Transform } from 'stream';
import { isAbsolute } from 'path';
import { execFile } from 'child_process';
import { promisify } from 'util';
import sharp from 'sharp';

const execFileAsync = promisify(execFile);

const app = express();
const PORT = process.env.PORT || 3000;
const BOT_TOKEN = process.env.TG_BOT_TOKEN;
const AUTH_SECRET = process.env.AUTH_SECRET;
const TG_API = process.env.TG_LOCAL_API || 'https://api.telegram.org';
const TEMP_DIR = process.env.TEMP_DIR || '/tmp/tg-s3-processor';

// Timeout constants for TG API calls (server-side protection against hangs)
const TIMEOUT_API = 30_000;            // 30s for getFile and similar API method calls
const TIMEOUT_TRANSFER = 10 * 60_000;  // 10 min for file download/upload operations (up to 2GB)

// Validate required env vars at startup to fail fast
const REQUIRED_ENV = { TG_BOT_TOKEN: BOT_TOKEN, AUTH_SECRET };
for (const [name, value] of Object.entries(REQUIRED_ENV)) {
  if (!value) { console.error(`FATAL: ${name} is not set`); process.exit(1); }
}

if (!existsSync(TEMP_DIR)) mkdirSync(TEMP_DIR, { recursive: true });

// Auth middleware (timing-safe comparison to prevent secret extraction via timing oracle)
function authMiddleware(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth) return fail(req, res, 401, 'Unauthorized');
  const expected = `Bearer ${AUTH_SECRET}`;
  if (auth.length !== expected.length ||
      !timingSafeEqual(Buffer.from(auth), Buffer.from(expected))) {
    return fail(req, res, 401, 'Unauthorized');
  }
  next();
}

// Never let the bot token reach logs or error bodies (fetch errors can embed the URL)
function redact(msg) {
  let text = String(msg ?? '');
  if (BOT_TOKEN) text = text.split(BOT_TOKEN).join('<bot-token>');
  return text;
}

function errMessage(err) {
  if (!err) return 'unknown error';
  const parts = [err.name && err.name !== 'Error' ? `${err.name}: ${err.message}` : err.message];
  // undici puts the real network reason (ECONNREFUSED, socket closed...) in err.cause
  if (err.cause) parts.push(`cause: ${err.cause.code || ''} ${err.cause.message || err.cause}`.trim());
  return redact(parts.join(' | '));
}

// Log a failed request and answer with a JSON error the Worker surfaces in the S3 error body
function fail(req, res, status, err) {
  const msg = typeof err === 'string' ? redact(err) : errMessage(err);
  console.error(`[${req.reqId}] ${req.method} ${req.path} -> ${status}: ${msg}`);
  if (typeof err !== 'string' && err?.stack) console.error(redact(err.stack));
  if (!res.headersSent) res.status(status).json({ error: msg });
  else res.destroy();
}

// Access log: one line in, one line out, so a request that never arrives is distinguishable
// from one that fails. Logged before auth; no header values are printed.
app.use((req, res, next) => {
  req.reqId = randomUUID().slice(0, 8);
  const started = Date.now();
  console.log(`[${req.reqId}] -> ${req.method} ${req.path} len=${req.headers['content-length'] ?? '-'} te=${req.headers['transfer-encoding'] ?? '-'} auth=${req.headers.authorization ? 'yes' : 'no'}`);
  res.on('finish', () => console.log(`[${req.reqId}] <- ${res.statusCode} ${req.method} ${req.path} ${Date.now() - started}ms`));
  res.on('close', () => { if (!res.writableFinished) console.warn(`[${req.reqId}] connection closed before response finished (${Date.now() - started}ms)`); });
  next();
});

// Auth BEFORE body parsing to prevent unauthenticated 50MB JSON DoS
app.use(authMiddleware);

// Authenticated health check: confirms the secret matches and the Bot API is reachable
app.get('/health', async (req, res) => {
  try {
    const r = await fetch(`${TG_API}/bot${BOT_TOKEN}/getMe`, { signal: AbortSignal.timeout(TIMEOUT_API) });
    const body = await r.json().catch(() => ({}));
    res.status(r.ok ? 200 : 502).json({
      ok: r.ok, botApi: TG_API.startsWith('https://api.telegram.org') ? 'cloud' : 'local',
      botApiStatus: r.status, bot: body.result?.username, error: body.description,
    });
  } catch (err) {
    fail(req, res, 502, err);
  }
});
app.use(express.json({ limit: '50mb' }));

// --- Job queue (in-memory) ---
const jobs = new Map();
const JOB_TTL_MS = 30 * 60 * 1000; // 30 minutes

// Periodically purge completed/failed jobs older than TTL
setInterval(() => {
  const now = Date.now();
  for (const [id, job] of jobs) {
    if ((job.status === 'completed' || job.status === 'failed') && job.finishedAt && now - job.finishedAt > JOB_TTL_MS) {
      jobs.delete(id);
    }
  }
}, 5 * 60 * 1000); // Every 5 minutes

app.post('/api/jobs', async (req, res) => {
  const { bucket, key, tg_file_id, job_type } = req.body;
  const jobId = randomUUID();

  jobs.set(jobId, { status: 'queued', bucket, key, tg_file_id, job_type, results: null, error: null });
  res.json({ jobId, status: 'queued' });

  // Process async
  processJob(jobId).catch(err => {
    const job = jobs.get(jobId);
    if (job) { job.status = 'failed'; job.error = err.message; job.finishedAt = Date.now(); }
  });
});

app.get('/api/jobs/:id', (req, res) => {
  const job = jobs.get(req.params.id);
  if (!job) return fail(req, res, 404, 'Job not found');
  res.json({ jobId: req.params.id, ...job });
});

// Stream the request body to disk. Rejects when the client aborts or the body is shorter/longer
// than Content-Length, so a proxy that truncates the upload is reported instead of hanging or
// uploading a partial file. Returns { size, md5 } (md5 is a Buffer).
async function receiveBodyToFile(req, path) {
  const expected = req.headers['content-length'] !== undefined ? parseInt(req.headers['content-length'], 10) : null;
  const hash = createHash('md5');
  let size = 0;
  const meter = new Transform({
    transform(chunk, _enc, cb) { hash.update(chunk); size += chunk.length; cb(null, chunk); },
  });
  const started = Date.now();
  try {
    await pipeline(req, meter, createWriteStream(path));
  } catch (err) {
    const e = new Error(`receiving request body failed after ${size}${expected !== null ? `/${expected}` : ''} bytes in ${Date.now() - started}ms: ${err.message}`);
    e.status = 400;
    throw e;
  }
  if (req.aborted || (expected !== null && size !== expected)) {
    const e = new Error(`request body incomplete: received ${size} of ${expected ?? '?'} bytes in ${Date.now() - started}ms (client or proxy cut the upload)`);
    e.status = 400;
    throw e;
  }
  console.log(`[${req.reqId}] received ${size} bytes in ${Date.now() - started}ms`);
  return { size, md5: hash.digest() };
}

// Send a file on disk to Telegram via sendDocument; throws with Telegram's own description on failure.
async function sendDocumentFromFile(req, path, { chatId, filename, contentType, messageThreadId }) {
  let fileBlob;
  try {
    const { openAsBlob } = await import('node:fs');
    fileBlob = await openAsBlob(path, { type: contentType });
  } catch {
    const fileBuffer = await readFile(path);
    fileBlob = new Blob([fileBuffer], { type: contentType });
  }
  const form = new FormData();
  form.append('chat_id', chatId);
  form.append('document', fileBlob, filename);
  if (messageThreadId) form.append('message_thread_id', messageThreadId.toString());

  const started = Date.now();
  let tgRes;
  try {
    tgRes = await fetch(`${TG_API}/bot${BOT_TOKEN}/sendDocument`, {
      method: 'POST', body: form, signal: AbortSignal.timeout(TIMEOUT_TRANSFER),
    });
  } catch (err) {
    const e = new Error(`Bot API sendDocument request failed (${TG_API.startsWith('https://api.telegram.org') ? 'cloud' : 'local'} Bot API): ${errMessage(err)}`);
    e.status = 502;
    throw e;
  }
  const text = await tgRes.text();
  let data = null;
  try { data = JSON.parse(text); } catch {}
  if (!tgRes.ok || !data?.ok) {
    const e = new Error(`Bot API sendDocument returned ${tgRes.status}: ${redact((data?.description || text).slice(0, 500))}`);
    e.status = 502;
    throw e;
  }
  const doc = data.result?.document;
  if (!doc) {
    const e = new Error('Bot API sendDocument response missing document field (file may have been sent as another media type)');
    e.status = 502;
    throw e;
  }
  console.log(`[${req.reqId}] sendDocument ok in ${Date.now() - started}ms (message ${data.result.message_id})`);
  return { messageId: data.result.message_id, doc };
}

// --- Proxy endpoints ---

// Download file from TG via Local Bot API
app.post('/api/proxy/get', async (req, res) => {
  try {
    const { file_id } = req.body;
    const tgRes = await fetchTgFile(file_id, { signal: AbortSignal.timeout(TIMEOUT_TRANSFER) });
    if (!tgRes.ok) return fail(req, res, 502, `TG download failed: ${tgRes.status}`);

    res.set('Content-Type', tgRes.headers.get('content-type') || 'application/octet-stream');
    if (tgRes.headers.get('content-length')) res.set('Content-Length', tgRes.headers.get('content-length'));

    const reader = tgRes.body.getReader();
    while (true) {
      const { done, value } = await reader.read();
      if (done) { res.end(); return; }
      const ok = res.write(Buffer.from(value));
      if (!ok) await new Promise(resolve => res.once('drain', resolve));
    }
  } catch (err) {
    fail(req, res, 500, err);
  }
});

// Upload file to TG via Local Bot API (streams to temp file to avoid OOM on large files)
app.post('/api/proxy/put', async (req, res) => {
  const tempPath = join(TEMP_DIR, `put-${randomUUID()}`);
  try {
    const chatId = req.headers['x-chat-id'] || req.query.chat_id;
    if (!chatId) return fail(req, res, 400, 'Missing X-Chat-Id');
    const filename = req.headers['x-filename'] || req.query.filename || 'file';
    const contentType = req.headers['x-content-type'] || req.query.content_type || 'application/octet-stream';
    const messageThreadId = req.headers['x-message-thread-id'] || req.query.message_thread_id;

    await receiveBodyToFile(req, tempPath);
    const { messageId, doc } = await sendDocumentFromFile(req, tempPath, { chatId, filename, contentType, messageThreadId });

    res.json({
      tgChatId: chatId,
      tgMessageId: messageId,
      tgFileId: doc.file_id,
      tgFileUniqueId: doc.file_unique_id,
    });
  } catch (err) {
    fail(req, res, err.status || 500, err);
  } finally {
    try { unlinkSync(tempPath); } catch {}
  }
});

// Range read from TG file
app.post('/api/proxy/range', async (req, res) => {
  try {
    const { file_id, start, end } = req.body;
    const tgRes = await fetchTgFile(file_id, {
      headers: { 'Range': `bytes=${start}-${end}` },
      signal: AbortSignal.timeout(TIMEOUT_TRANSFER),
    });

    res.status(tgRes.status);
    res.set('Content-Type', tgRes.headers.get('content-type') || 'application/octet-stream');
    if (tgRes.headers.get('content-length')) res.set('Content-Length', tgRes.headers.get('content-length'));
    if (tgRes.headers.get('content-range')) res.set('Content-Range', tgRes.headers.get('content-range'));
    if (!tgRes.body) { res.end(); return; }

    const reader = tgRes.body.getReader();
    while (true) {
      const { done, value } = await reader.read();
      if (done) { res.end(); return; }
      const ok = res.write(Buffer.from(value));
      if (!ok) await new Promise(resolve => res.once('drain', resolve));
    }
  } catch (err) {
    fail(req, res, 500, err);
  }
});

// Large file upload: stream body to disk, compute ETag, optionally encrypt, upload to TG
// Worker streams the request body directly here without buffering, enabling PutObject up to 2GB.
app.post('/api/proxy/put-full', async (req, res) => {
  const rawPath = join(TEMP_DIR, `putraw-${randomUUID()}`);
  const encPath = join(TEMP_DIR, `putenc-${randomUUID()}`);
  try {
    const chatId = req.headers['x-chat-id'];
    const filename = req.headers['x-filename'] || 'file';
    const contentType = req.headers['x-content-type'] || 'application/octet-stream';
    const messageThreadId = req.headers['x-message-thread-id'];
    const sseKey = req.headers['x-sse-key']; // SSE-C key (base64)
    const sseS3Key = req.headers['x-sse-s3-key']; // SSE-S3 master key (base64)
    const expectedMd5 = req.headers['x-content-md5'];

    if (!chatId) return fail(req, res, 400, 'Missing X-Chat-Id');

    // 1. Stream body to temp file with backpressure, computing MD5 hash simultaneously
    const { size, md5: digestBuf } = await receiveBodyToFile(req, rawPath);
    const md5Hex = digestBuf.toString('hex');
    const md5Base64 = digestBuf.toString('base64');
    const etag = `"${md5Hex}"`;

    // 2. Validate Content-MD5 if provided
    if (expectedMd5 && md5Base64 !== expectedMd5) {
      return fail(req, res, 400, 'Content-MD5 mismatch');
    }

    // 3. Optionally encrypt (stream to another temp file)
    let uploadPath = rawPath;
    const encryptKey = sseKey || sseS3Key;
    if (encryptKey && size > 0) {
      await streamEncryptFile(rawPath, encPath, encryptKey);
      uploadPath = encPath;
    }

    // 4. Upload to TG via sendDocument
    const { messageId, doc } = await sendDocumentFromFile(req, uploadPath, { chatId, filename, contentType, messageThreadId });

    res.json({
      etag,
      tgChatId: chatId,
      tgMessageId: messageId,
      tgFileId: doc.file_id,
      tgFileUniqueId: doc.file_unique_id,
      size,
    });
  } catch (err) {
    fail(req, res, err.status || 500, err);
  } finally {
    try { unlinkSync(rawPath); } catch {}
    try { unlinkSync(encPath); } catch {}
  }
});

// Stream-encrypt a file: output format = [12-byte IV][ciphertext][16-byte GCM auth tag]
// Compatible with Web Crypto AES-GCM used by Worker's sse.ts
async function streamEncryptFile(inputPath, outputPath, keyBase64) {
  const iv = randomBytes(12);
  const keyBuf = Buffer.from(keyBase64, 'base64');
  if (keyBuf.length !== 32) throw new Error(`AES-256 key must be 32 bytes, got ${keyBuf.length}`);
  const cipher = createCipheriv('aes-256-gcm', keyBuf, iv);

  const rs = createReadStream(inputPath);
  const ws = createWriteStream(outputPath);

  await new Promise((resolve, reject) => {
    ws.on('error', reject);
    rs.on('error', reject);
    cipher.on('error', reject);
    ws.write(iv); // IV header
    rs.pipe(cipher);
    cipher.on('data', chunk => {
      const ok = ws.write(chunk);
      if (!ok) { cipher.pause(); ws.once('drain', () => cipher.resume()); }
    });
    cipher.on('end', () => {
      ws.write(cipher.getAuthTag()); // 16-byte auth tag
      ws.end(resolve);
    });
  });
}

// Download, decrypt, and stream back (for encrypted files >20MB that Worker can't buffer)
// Uses temp files + streaming decryption to avoid holding entire file in memory.
// AES-256-GCM format: [12-byte IV][ciphertext][16-byte auth tag]
app.post('/api/proxy/get-decrypt', async (req, res) => {
  const encPath = join(TEMP_DIR, `enc-${randomUUID()}`);
  const decPath = join(TEMP_DIR, `dec-${randomUUID()}`);
  try {
    const { file_id, key_base64, range_start, range_end } = req.body;
    if (!file_id || !key_base64) {
      return fail(req, res, 400, 'Missing file_id or key_base64');
    }

    // 1. Download encrypted file from TG to temp file (streaming, no memory buffering)
    const tgRes = await fetchTgFile(file_id, { signal: AbortSignal.timeout(TIMEOUT_TRANSFER) });
    if (!tgRes.ok) return fail(req, res, 502, `TG download failed: ${tgRes.status}`);

    const ws = createWriteStream(encPath);
    const reader = tgRes.body.getReader();
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const ok = ws.write(Buffer.from(value));
      if (!ok) await new Promise(resolve => ws.once('drain', resolve));
    }
    await new Promise((resolve, reject) => { ws.end(resolve); ws.on('error', reject); });

    // 2. Read IV (first 12 bytes) and auth tag (last 16 bytes) from encrypted file
    const encStat = await stat(encPath);
    const encSize = encStat.size;
    if (encSize < 28) return fail(req, res, 500, 'Encrypted data too short');

    const fh = await openFile(encPath, 'r');
    const ivBuf = Buffer.alloc(12);
    await fh.read(ivBuf, 0, 12, 0);
    const authTagBuf = Buffer.alloc(16);
    await fh.read(authTagBuf, 0, 16, encSize - 16);
    await fh.close();

    // 3. Stream-decrypt ciphertext to another temp file
    const keyBuf = Buffer.from(key_base64, 'base64');
    if (keyBuf.length !== 32) return fail(req, res, 400, `AES-256 key must be 32 bytes, got ${keyBuf.length}`);
    const decipher = createDecipheriv('aes-256-gcm', keyBuf, ivBuf);
    decipher.setAuthTag(authTagBuf);

    // Ciphertext is between IV and auth tag
    const cipherStream = createReadStream(encPath, { start: 12, end: encSize - 17 });
    const decStream = createWriteStream(decPath);

    try {
      await pipeline(cipherStream, decipher, decStream);
    } catch {
      return fail(req, res, 403, 'Decryption failed. The provided encryption key does not match.');
    }

    // 4. Serve decrypted file (with optional range support)
    const decStat = await stat(decPath);
    const decSize = decStat.size;

    if (range_start !== undefined && range_end !== undefined) {
      const start = parseInt(range_start, 10);
      const end = Math.min(parseInt(range_end, 10), decSize - 1);
      if (!Number.isFinite(start) || !Number.isFinite(end) || start < 0 || start > end || start >= decSize) {
        return fail(req, res, 416, 'Range not satisfiable');
      }
      res.set('Content-Range', `bytes ${start}-${end}/${decSize}`);
      res.set('Content-Length', (end - start + 1).toString());
      res.set('X-Decrypted-Size', decSize.toString());
      res.status(206);
      const rangeStream = createReadStream(decPath, { start, end });
      await pipeline(rangeStream, res);
    } else {
      res.set('Content-Length', decSize.toString());
      res.set('X-Decrypted-Size', decSize.toString());
      const fullStream = createReadStream(decPath);
      await pipeline(fullStream, res);
    }
  } catch (err) {
    fail(req, res, 500, err);
  } finally {
    try { unlinkSync(encPath); } catch {}
    try { unlinkSync(decPath); } catch {}
  }
});

// Consolidate multipart parts: download all parts from TG, combine, optionally encrypt, upload as single file
app.post('/api/proxy/consolidate', async (req, res) => {
  const tempPath = join(TEMP_DIR, `consolidate-${randomUUID()}`);
  const encPath = join(TEMP_DIR, `consolidate-enc-${randomUUID()}`);
  try {
    const { file_ids, chat_id, filename, content_type, message_thread_id, sse_key, sse_s3_key } = req.body;
    if (!file_ids || !Array.isArray(file_ids) || !chat_id) {
      return fail(req, res, 400, 'Missing file_ids or chat_id');
    }
    if (file_ids.length > 10000) {
      return fail(req, res, 400, 'file_ids exceeds maximum of 10000 parts');
    }

    // Download all parts and stream to temp file
    const writeStream = createWriteStream(tempPath);
    const hash = createHash('md5');

    // Attach error handler before any writes to catch disk errors
    const writeError = new Promise((_, reject) => writeStream.on('error', reject));

    for (const fileId of file_ids) {
      const tgRes = await fetchTgFile(fileId, { signal: AbortSignal.timeout(TIMEOUT_TRANSFER) });
      if (!tgRes.ok) throw new Error(`Download part failed: ${tgRes.status}`);

      const reader = tgRes.body.getReader();
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const buf = Buffer.from(value);
        hash.update(buf);
        const ok = writeStream.write(buf);
        if (!ok) await new Promise(resolve => writeStream.once('drain', resolve));
      }
    }

    await Promise.race([
      new Promise(resolve => writeStream.end(resolve)),
      writeError,
    ]);

    const etag = hash.digest('hex');

    // Optionally encrypt the consolidated file (SSE-C or SSE-S3)
    const encryptKey = sse_key || sse_s3_key;
    let uploadPath = tempPath;
    if (encryptKey) {
      await streamEncryptFile(tempPath, encPath, encryptKey);
      uploadPath = encPath;
    }

    // Upload combined file via Local Bot API
    const { messageId, doc } = await sendDocumentFromFile(req, uploadPath, {
      chatId: chat_id, filename, contentType: content_type, messageThreadId: message_thread_id,
    });

    res.json({
      tgChatId: chat_id,
      tgMessageId: messageId,
      tgFileId: doc.file_id,
      tgFileUniqueId: doc.file_unique_id,
      etag,
    });
  } catch (err) {
    fail(req, res, err.status || 500, err);
  } finally {
    try { unlinkSync(tempPath); } catch {}
    try { unlinkSync(encPath); } catch {}
  }
});

// Image resize endpoint (synchronous, for Worker to call directly)
app.get('/api/image/resize', async (req, res) => {
  try {
    const { tg_file_id, width, format, quality } = req.query;
    const tgRes = await fetchTgFile(tg_file_id, { signal: AbortSignal.timeout(TIMEOUT_TRANSFER) });
    if (!tgRes.ok) return fail(req, res, 502, 'TG download failed');

    const inputBuffer = Buffer.from(await tgRes.arrayBuffer());
    let img = sharp(inputBuffer);

    if (width) {
      const w = Math.min(Math.max(parseInt(width, 10) || 0, 1), 8192);
      img = img.resize(w, null, { withoutEnlargement: true });
    }

    const fmt = format || 'jpeg';
    const q = quality ? parseInt(quality, 10) : undefined;
    switch (fmt) {
      case 'webp': img = img.webp({ quality: q || 80 }); break;
      case 'png': img = img.png(); break;
      case 'avif': img = img.avif({ quality: q || 65 }); break;
      default: img = img.jpeg({ quality: q || 90, mozjpeg: true }); break;
    }

    const output = await img.toBuffer();
    const mimeMap = { jpeg: 'image/jpeg', webp: 'image/webp', png: 'image/png', avif: 'image/avif' };

    res.set('Content-Type', mimeMap[fmt] || 'image/jpeg');
    res.set('Content-Length', output.length.toString());
    res.send(output);
  } catch (err) {
    fail(req, res, 500, err);
  }
});

// --- Job processing ---

async function processJob(jobId) {
  const job = jobs.get(jobId);
  job.status = 'processing';

  // Download source file from TG
  const tgRes = await fetchTgFile(job.tg_file_id, { signal: AbortSignal.timeout(TIMEOUT_TRANSFER) });
  if (!tgRes.ok) throw new Error(`TG download failed: ${tgRes.status}`);
  const inputBuffer = Buffer.from(await tgRes.arrayBuffer());

  const results = [];

  switch (job.job_type) {
    case 'image_convert': {
      // HEIC -> JPEG full size
      const fullJpeg = await sharp(inputBuffer).jpeg({ quality: 90, mozjpeg: true }).toBuffer();
      results.push(await uploadDerivative(job, 'full.jpg', fullJpeg, 'image/jpeg'));

      // WebP thumbnail 400px
      const thumb400 = await sharp(inputBuffer)
        .resize(400, null, { withoutEnlargement: true })
        .webp({ quality: 80 })
        .toBuffer();
      results.push(await uploadDerivative(job, 'thumb_400.webp', thumb400, 'image/webp'));

      // WebP thumbnail 200px
      const thumb200 = await sharp(inputBuffer)
        .resize(200, null, { withoutEnlargement: true })
        .webp({ quality: 75 })
        .toBuffer();
      results.push(await uploadDerivative(job, 'thumb_200.webp', thumb200, 'image/webp'));

      // Extract metadata
      const metadata = await sharp(inputBuffer).metadata();
      const metaJson = JSON.stringify({
        width: metadata.width, height: metadata.height,
        format: metadata.format, density: metadata.density,
        hasAlpha: metadata.hasAlpha, space: metadata.space,
      });
      results.push(await uploadDerivative(job, 'metadata.json', Buffer.from(metaJson), 'application/json'));
      break;
    }

    case 'video_transcode': {
      const inputPath = join(TEMP_DIR, `${jobId}-input`);
      const outputPath = join(TEMP_DIR, `${jobId}-output.mp4`);
      const posterPath = join(TEMP_DIR, `${jobId}-poster.jpg`);

      try {
        await writeFile(inputPath, inputBuffer);

        // Transcode to H.264 MP4
        await execFileAsync('ffmpeg', [
          '-i', inputPath,
          '-c:v', 'libx264', '-preset', 'medium', '-crf', '23',
          '-c:a', 'aac', '-b:a', '128k',
          '-movflags', '+faststart',
          '-y', outputPath,
        ]);

        // Extract poster frame
        await execFileAsync('ffmpeg', [
          '-i', inputPath,
          '-ss', '00:00:01', '-vframes', '1',
          '-y', posterPath,
        ]);

        const mp4Buffer = await readFile(outputPath);
        results.push(await uploadDerivative(job, 'video.mp4', mp4Buffer, 'video/mp4'));

        if (existsSync(posterPath)) {
          const posterBuffer = await readFile(posterPath);
          results.push(await uploadDerivative(job, 'poster.jpg', posterBuffer, 'image/jpeg'));
        }
      } finally {
        for (const p of [inputPath, outputPath, posterPath]) {
          try { unlinkSync(p); } catch {}
        }
      }
      break;
    }

    case 'live_photo': {
      // Input expected as HEIC; MOV should be uploaded separately with a paired key
      const jpeg = await sharp(inputBuffer).jpeg({ quality: 90 }).toBuffer();
      results.push(await uploadDerivative(job, 'still.jpg', jpeg, 'image/jpeg'));

      const thumb = await sharp(inputBuffer)
        .resize(400, null, { withoutEnlargement: true })
        .webp({ quality: 80 })
        .toBuffer();
      results.push(await uploadDerivative(job, 'thumb_400.webp', thumb, 'image/webp'));
      break;
    }
  }

  job.status = 'completed';
  job.results = results;
  job.finishedAt = Date.now();
}

async function uploadDerivative(job, derivativeName, buffer, contentType) {
  const key = `${job.key}._derivatives/${derivativeName}`;

  const form = new FormData();
  if (!process.env.DEFAULT_CHAT_ID) throw new Error('DEFAULT_CHAT_ID is not configured');
  form.append('chat_id', process.env.DEFAULT_CHAT_ID);
  form.append('document', new Blob([buffer], { type: contentType }), derivativeName);
  form.append('caption', key);

  const tgRes = await fetch(`${TG_API}/bot${BOT_TOKEN}/sendDocument`, {
    method: 'POST',
    body: form,
    signal: AbortSignal.timeout(TIMEOUT_TRANSFER),
  });

  if (!tgRes.ok) {
    const text = await tgRes.text();
    throw new Error(`Failed to upload derivative ${derivativeName}: ${text}`);
  }

  const data = await tgRes.json();
  const doc = data.result?.document;
  if (!doc) throw new Error(`TG response missing document field for ${derivativeName}`);

  return {
    key,
    contentType,
    size: buffer.length,
    tgFileId: doc.file_id,
    tgMessageId: data.result.message_id,
  };
}

// Download a Telegram file. A Bot API server started with --local returns an absolute
// file_path and does not serve /file/ over HTTP; read it straight from disk in that case
// (processor and bot-api share a filesystem on single-host setups).
async function fetchTgFile(fileId, init = {}) {
  const filePath = await getFilePath(fileId);
  if (isAbsolute(filePath) && existsSync(filePath)) {
    const { size } = await stat(filePath);
    const range = /^bytes=(\d+)-(\d*)$/.exec(init.headers?.Range || init.headers?.range || '');
    if (range) {
      const start = parseInt(range[1], 10);
      const end = Math.min(range[2] ? parseInt(range[2], 10) : size - 1, size - 1);
      if (start >= size || start > end) {
        return new Response(null, { status: 416, headers: { 'Content-Range': `bytes */${size}` } });
      }
      return new Response(Readable.toWeb(createReadStream(filePath, { start, end })), {
        status: 206,
        headers: { 'Content-Length': String(end - start + 1), 'Content-Range': `bytes ${start}-${end}/${size}`, 'Content-Type': 'application/octet-stream' },
      });
    }
    return new Response(Readable.toWeb(createReadStream(filePath)), {
      status: 200, headers: { 'Content-Length': String(size), 'Content-Type': 'application/octet-stream' },
    });
  }
  const url = `${TG_API}/file/bot${BOT_TOKEN}/${filePath}`;
  return fetch(url, init);
}

async function getFilePath(fileId) {
  const res = await fetch(`${TG_API}/bot${BOT_TOKEN}/getFile`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ file_id: fileId }),
    signal: AbortSignal.timeout(TIMEOUT_API),
  });
  if (!res.ok) throw new Error(`getFile failed: ${res.status} ${redact((await res.text()).slice(0, 300))}`);
  const data = await res.json();
  if (!data.ok || !data.result?.file_path) throw new Error('No file_path in getFile response');
  return data.result.file_path;
}

// Errors thrown outside route try/catch (e.g. JSON body parsing) still get logged and a JSON body
app.use((err, req, res, _next) => fail(req, res, err.status || err.statusCode || 500, err));

app.listen(PORT, () => {
  console.log(`tg-s3-processor running on port ${PORT}`);
});
