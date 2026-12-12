import type { Env } from '../types';
import { VPS_PROXY_TIMEOUT, VPS_LONG_TIMEOUT } from '../constants';

export interface MediaJobRequest {
  bucket: string;
  key: string;
  tgFileId: string;
  jobType: 'image_convert' | 'video_transcode' | 'live_photo';
}

export interface MediaJobResponse {
  jobId: string;
  status: 'queued' | 'processing' | 'completed' | 'failed';
  results?: Array<{
    key: string;
    contentType: string;
    size: number;
    tgFileId: string;
    tgMessageId: number;
  }>;
  error?: string;
}

const VPS_MAX_RETRIES = 2;

/**
 * A failed call to the VPS processor. The message carries the processor's own error text (or the
 * network reason and elapsed time) so it can be surfaced in the S3 error body instead of a bare 500.
 * It is ASCII-only and short because it also goes into the x-amz-error-message header.
 */
export class VpsUpstreamError extends Error {
  /** HTTP status the processor answered with; 0 when no response arrived. */
  readonly upstreamStatus: number;
  constructor(op: string, upstreamStatus: number, detail: string, elapsedMs: number) {
    const clean = detail.replace(/<[^>]*>/g, ' ').replace(/[^\x20-\x7e]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 300);
    const where = upstreamStatus ? `HTTP ${upstreamStatus}` : 'no response';
    super(`VPS ${op} failed (${where} after ${elapsedMs}ms): ${clean || 'empty body'}`);
    this.name = 'VpsUpstreamError';
    this.upstreamStatus = upstreamStatus;
  }
}

/** Read a processor error body: JSON {error} from the processor, or raw text from a proxy in front of it. */
async function upstreamDetail(res: Response): Promise<string> {
  const text = await res.text().catch(() => '');
  try {
    const parsed = JSON.parse(text) as { error?: unknown };
    if (parsed && typeof parsed.error === 'string') return parsed.error;
  } catch { /* not JSON: proxy or platform error page */ }
  const location = res.headers.get('location');
  if (res.status >= 300 && res.status < 400 && location) {
    return `processor URL redirected to ${location}; set VPS_URL to the final URL (a streamed body cannot follow redirects)`;
  }
  return text;
}

export class VpsClient {
  private baseUrl: string;
  private secret: string;

  constructor(env: Env) {
    this.baseUrl = env.VPS_URL!;
    this.secret = env.VPS_SECRET!;
  }

  private headers(): Record<string, string> {
    return {
      'Authorization': `Bearer ${this.secret}`,
      'Content-Type': 'application/json',
    };
  }

  /** Retry on fast transient failures (connection refused, DNS, quick 502/503). */
  private async withRetry<T>(fn: () => Promise<T>): Promise<T> {
    let lastError: Error | null = null;
    for (let attempt = 0; attempt < VPS_MAX_RETRIES; attempt++) {
      try {
        return await fn();
      } catch (e) {
        lastError = e as Error;
        // Only retry on network/timeout errors (not HTTP 4xx application errors)
        const isNetworkError = e instanceof TypeError; // fetch() network failure
        const isTimeout = e instanceof DOMException && e.name === 'AbortError';
        if ((isNetworkError || isTimeout) && attempt < VPS_MAX_RETRIES - 1) {
          await new Promise(r => setTimeout(r, 500 * (attempt + 1)));
          continue;
        }
        throw e;
      }
    }
    throw lastError!;
  }

  async submitJob(job: MediaJobRequest): Promise<MediaJobResponse> {
    return this.withRetry(async () => {
      const res = await fetch(`${this.baseUrl}/api/jobs`, {
        method: 'POST',
        headers: this.headers(),
        body: JSON.stringify({
          bucket: job.bucket,
          key: job.key,
          tg_file_id: job.tgFileId,
          job_type: job.jobType,
        }),
        signal: AbortSignal.timeout(VPS_PROXY_TIMEOUT),
      });
      if (!res.ok) throw new Error(`VPS job submit failed: ${res.status}`);
      return res.json();
    });
  }

  async getJobStatus(jobId: string): Promise<MediaJobResponse> {
    return this.withRetry(async () => {
      const res = await fetch(`${this.baseUrl}/api/jobs/${jobId}`, {
        headers: this.headers(),
        signal: AbortSignal.timeout(VPS_PROXY_TIMEOUT),
      });
      if (!res.ok) throw new Error(`VPS job query failed: ${res.status}`);
      return res.json();
    });
  }

  async proxyGet(fileId: string): Promise<Response> {
    return this.withRetry(async () => {
      const res = await fetch(`${this.baseUrl}/api/proxy/get`, {
        method: 'POST',
        headers: this.headers(),
        body: JSON.stringify({ file_id: fileId }),
        signal: AbortSignal.timeout(VPS_PROXY_TIMEOUT),
      });
      if (!res.ok) throw new Error(`VPS proxy get failed: ${res.status}`);
      return res;
    });
  }

  async proxyRange(fileId: string, start: number, end: number): Promise<Response> {
    return this.withRetry(async () => {
      const res = await fetch(`${this.baseUrl}/api/proxy/range`, {
        method: 'POST',
        headers: this.headers(),
        body: JSON.stringify({ file_id: fileId, start, end }),
        signal: AbortSignal.timeout(VPS_PROXY_TIMEOUT),
      });
      if (!res.ok) throw new Error(`VPS proxy range failed: ${res.status}`);
      return res;
    });
  }

  async imageResize(fileId: string, width?: string | null, format?: string | null, quality?: string | null): Promise<Response> {
    return this.withRetry(async () => {
      const params = new URLSearchParams();
      params.set('tg_file_id', fileId);
      if (width) params.set('width', width);
      if (format) params.set('format', format);
      if (quality) params.set('quality', quality);
      const res = await fetch(`${this.baseUrl}/api/image/resize?${params}`, {
        headers: { 'Authorization': `Bearer ${this.secret}` },
        signal: AbortSignal.timeout(VPS_PROXY_TIMEOUT),
      });
      if (!res.ok) throw new Error(`VPS image resize failed: ${res.status}`);
      return res;
    });
  }

  /** Stream a large file directly to VPS for upload to TG (no Worker memory buffering). */
  async proxyPutFull(
    body: ReadableStream<Uint8Array>,
    chatId: string, filename: string, contentType: string,
    contentLength: number,
    options?: {
      messageThreadId?: number | null;
      sseKeyBase64?: string;
      sseS3KeyBase64?: string;
      contentMd5?: string;
    },
  ): Promise<Response> {
    // No retry: body stream can only be consumed once
    const headers: Record<string, string> = {
      'Authorization': `Bearer ${this.secret}`,
      'Content-Type': 'application/octet-stream',
      'Content-Length': contentLength.toString(),
      'X-Chat-Id': chatId,
      'X-Filename': filename,
      'X-Content-Type': contentType,
    };
    if (options?.messageThreadId) headers['X-Message-Thread-Id'] = options.messageThreadId.toString();
    if (options?.sseKeyBase64) headers['X-SSE-Key'] = options.sseKeyBase64;
    if (options?.sseS3KeyBase64) headers['X-SSE-S3-Key'] = options.sseS3KeyBase64;
    if (options?.contentMd5) headers['X-Content-MD5'] = options.contentMd5;

    // FixedLengthStream makes the runtime send a real Content-Length instead of chunked
    // encoding (some reverse proxies in front of the processor reject or buffer chunked bodies),
    // and errors if the client's body is shorter or longer than declared.
    const FLS = (globalThis as { FixedLengthStream?: new (len: number) => TransformStream<Uint8Array, Uint8Array> }).FixedLengthStream;
    const sized = FLS ? body.pipeThrough(new FLS(contentLength)) : body;

    const started = Date.now();
    let res: Response;
    try {
      res = await fetch(`${this.baseUrl}/api/proxy/put-full`, {
        method: 'POST',
        headers,
        body: sized,
        redirect: 'manual',
        signal: AbortSignal.timeout(VPS_LONG_TIMEOUT),
        // Required by the fetch spec (Node/undici) for stream bodies; workerd streams without it.
        duplex: 'half',
      } as RequestInit);
    } catch (e) {
      const err = new VpsUpstreamError('put-full', 0, e instanceof Error ? `${e.name}: ${e.message}` : String(e), Date.now() - started);
      console.error(err.message);
      throw err;
    }
    if (!res.ok) {
      const err = new VpsUpstreamError('put-full', res.status, await upstreamDetail(res), Date.now() - started);
      console.error(err.message);
      throw err;
    }
    console.log(`VPS put-full ok: ${contentLength} bytes in ${Date.now() - started}ms`);
    return res;
  }

  /** Download and decrypt an encrypted file on the VPS side (streaming, no Worker memory buffering). */
  async proxyGetDecrypt(fileId: string, keyBase64: string, rangeStart?: number, rangeEnd?: number): Promise<Response> {
    return this.withRetry(async () => {
      const body: Record<string, unknown> = { file_id: fileId, key_base64: keyBase64 };
      if (rangeStart !== undefined && rangeEnd !== undefined) {
        body.range_start = rangeStart;
        body.range_end = rangeEnd;
      }
      const res = await fetch(`${this.baseUrl}/api/proxy/get-decrypt`, {
        method: 'POST',
        headers: this.headers(),
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(VPS_LONG_TIMEOUT),
      });
      if (!res.ok) throw new Error(`VPS proxy get-decrypt failed: ${res.status}`);
      return res;
    });
  }

  async proxyPut(data: ArrayBuffer, chatId: string, filename: string, contentType: string, messageThreadId?: number | null): Promise<Response> {
    return this.withRetry(async () => {
      const headers: Record<string, string> = {
        'Authorization': `Bearer ${this.secret}`,
        'Content-Type': contentType,
        'X-Chat-Id': chatId,
        'X-Filename': filename,
        'X-Content-Type': contentType,
      };
      if (messageThreadId) headers['X-Message-Thread-Id'] = messageThreadId.toString();
      const res = await fetch(`${this.baseUrl}/api/proxy/put`, {
        method: 'POST',
        headers,
        body: data,
        signal: AbortSignal.timeout(VPS_LONG_TIMEOUT),
      });
      if (!res.ok) {
        const err = new VpsUpstreamError('put', res.status, await upstreamDetail(res), 0);
        console.error(err.message);
        throw err;
      }
      return res;
    });
  }

  async consolidate(
    fileIds: string[], chatId: string, filename: string, contentType: string,
    messageThreadId?: number | null,
    options?: { sseKeyBase64?: string; sseS3KeyBase64?: string },
  ): Promise<Response> {
    return this.withRetry(async () => {
      const body: Record<string, unknown> = {
        file_ids: fileIds,
        chat_id: chatId,
        filename,
        content_type: contentType,
        message_thread_id: messageThreadId ?? undefined,
      };
      if (options?.sseKeyBase64) body.sse_key = options.sseKeyBase64;
      if (options?.sseS3KeyBase64) body.sse_s3_key = options.sseS3KeyBase64;

      const started = Date.now();
      const res = await fetch(`${this.baseUrl}/api/proxy/consolidate`, {
        method: 'POST',
        headers: this.headers(),
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(VPS_LONG_TIMEOUT),
      });
      if (!res.ok) {
        const err = new VpsUpstreamError('consolidate', res.status, await upstreamDetail(res), Date.now() - started);
        console.error(err.message);
        throw err;
      }
      return res;
    });
  }
}
