/**
 * NEXO Encrypted Media Storage Abstraction
 *
 * Supports:
 * 1. S3-compatible Object Storage (Cloudflare R2, MinIO, AWS S3)
 * 2. Local Encrypted Blob Storage (`local_encrypted`) for zero-dependency development & self-hosted deployment
 *
 * Security Guarantees (Section 15):
 * - Media is ALREADY encrypted on the client device with XChaCha20-Poly1305 before upload.
 * - Server validates size limits, MIME format whitelist, and SHA-256 integrity of the ciphertext.
 * - No permanent public URLs exist. Access requires short-lived signed tokens and atomic consumption locks.
 * - Immediately deletes binary blobs upon view-once consumption or expiration.
 */

import fs from 'fs/promises';
import path from 'path';
import crypto from 'crypto';
import {
  DeleteObjectCommand,
  GetObjectCommand,
  PutObjectCommand,
  S3Client,
} from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';
import { env } from '../../config/env';
import { logger } from '../../utils/logger';

const ALLOWED_ENCRYPTED_MIME_TYPES = new Set([
  'application/octet-stream',
  'application/x-nexo-ciphertext',
  'application/vnd.android.package-archive',
  'application/zip',
  'image/jpeg',
  'image/png',
  'image/webp',
  'video/mp4',
  'video/quicktime',
  'audio/aac',
  'audio/mp4',
  'audio/m4a',
  'audio/mpeg',
  'audio/ogg',
  'audio/wav',
  'audio/webm',
]);

export interface StorageProviderAdapter {
  readonly providerName: 'local_encrypted' | 's3';
  putEncryptedBlob(storageKey: string, ciphertextBuffer: Buffer): Promise<void>;
  getEncryptedBlob(storageKey: string): Promise<Buffer>;
  deleteEncryptedBlob(storageKey: string): Promise<void>;
  createPresignedDownloadUrl?(storageKey: string, ttlSeconds: number): Promise<string | null>;
  checkHealth(): Promise<{ healthy: boolean; provider: string }>;
}

class LocalEncryptedBlobStorage implements StorageProviderAdapter {
  readonly providerName = 'local_encrypted' as const;

  private resolveSafePath(storageKey: string): string {
    const safeName = storageKey.replace(/[^a-zA-Z0-9._-]/g, '_');
    const resolved = path.resolve(env.localStorageDir, safeName);
    if (!resolved.startsWith(path.resolve(env.localStorageDir))) {
      throw new Error('STORAGE_PATH_TRAVERSAL_BLOCKED');
    }
    return resolved;
  }

  async putEncryptedBlob(storageKey: string, ciphertextBuffer: Buffer): Promise<void> {
    await fs.mkdir(env.localStorageDir, { recursive: true });
    const filePath = this.resolveSafePath(storageKey);
    await fs.writeFile(filePath, ciphertextBuffer, { mode: 0o600 });
  }

  async getEncryptedBlob(storageKey: string): Promise<Buffer> {
    const filePath = this.resolveSafePath(storageKey);
    return fs.readFile(filePath);
  }

  async deleteEncryptedBlob(storageKey: string): Promise<void> {
    const filePath = this.resolveSafePath(storageKey);
    try {
      // Overwrite with random bytes before unlinking to prevent local disk forensic recovery
      const stat = await fs.stat(filePath);
      if (stat.size > 0 && stat.size <= env.maxMediaBytes) {
        await fs.writeFile(filePath, crypto.randomBytes(stat.size));
      }
      await fs.unlink(filePath);
    } catch {
      // Already deleted
    }
  }

  async checkHealth(): Promise<{ healthy: boolean; provider: string }> {
    try {
      await fs.mkdir(env.localStorageDir, { recursive: true });
      return { healthy: true, provider: 'local_encrypted' };
    } catch {
      return { healthy: false, provider: 'local_encrypted' };
    }
  }
}

class S3CompatibleEncryptedStorage implements StorageProviderAdapter {
  readonly providerName = 's3' as const;
  private client: S3Client;

  constructor() {
    this.client = new S3Client({
      region: env.s3.region,
      endpoint: env.s3.endpoint || undefined,
      forcePathStyle: env.s3.forcePathStyle,
      credentials: {
        accessKeyId: env.s3.accessKeyId,
        secretAccessKey: env.s3.secretAccessKey,
      },
    });
  }

  async putEncryptedBlob(storageKey: string, ciphertextBuffer: Buffer): Promise<void> {
    await this.client.send(
      new PutObjectCommand({
        Bucket: env.s3.bucket,
        Key: storageKey,
        Body: ciphertextBuffer,
        ContentType: 'application/x-nexo-ciphertext',
      })
    );
  }

  async getEncryptedBlob(storageKey: string): Promise<Buffer> {
    const resp = await this.client.send(
      new GetObjectCommand({
        Bucket: env.s3.bucket,
        Key: storageKey,
      })
    );
    if (!resp.Body) {
      throw new Error('STORAGE_OBJECT_NOT_FOUND');
    }
    const byteArray = await resp.Body.transformToByteArray();
    return Buffer.from(byteArray);
  }

  async deleteEncryptedBlob(storageKey: string): Promise<void> {
    try {
      await this.client.send(
        new DeleteObjectCommand({
          Bucket: env.s3.bucket,
          Key: storageKey,
        })
      );
    } catch (err) {
      logger.warn('S3_BLOB_DELETE_WARN', {
        errorName: err instanceof Error ? err.name : 'Unknown',
      });
    }
  }

  async createPresignedDownloadUrl(storageKey: string, ttlSeconds: number): Promise<string | null> {
    const command = new GetObjectCommand({
      Bucket: env.s3.bucket,
      Key: storageKey,
    });
    return getSignedUrl(this.client, command, { expiresIn: ttlSeconds });
  }

  async checkHealth(): Promise<{ healthy: boolean; provider: string }> {
    return {
      healthy: Boolean(env.s3.bucket && env.s3.accessKeyId && env.s3.secretAccessKey),
      provider: 's3',
    };
  }
}

export function validateMediaUploadMetadata(params: {
  mimeType: string;
  byteLength: number;
}): void {
  if (!ALLOWED_ENCRYPTED_MIME_TYPES.has(params.mimeType)) {
    throw new Error('UNSUPPORTED_MEDIA_FORMAT');
  }
  if (params.byteLength <= 0 || params.byteLength > env.maxMediaBytes) {
    throw new Error('MEDIA_SIZE_LIMIT_EXCEEDED');
  }
}

export const storageAdapter: StorageProviderAdapter =
  env.storageProvider === 's3'
    ? new S3CompatibleEncryptedStorage()
    : new LocalEncryptedBlobStorage();
