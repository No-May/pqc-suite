/**
 * Fixture: usages cryptographiques a detecter en TypeScript.
 *
 * Le detecteur TypeScript partage sa table et ses fonctions d'extraction avec
 * le detecteur JavaScript ; seule la grammaire change. Ce fichier existe pour
 * qu'un test verifie que la grammaire TSX lit bien les memes appels a travers
 * les annotations de type, ce qu'un fichier sans cryptographie ne peut pas
 * prouver.
 */

import { createHash, type Hash } from 'node:crypto';
import crypto from 'node:crypto';

export function fingerprint(payload: Buffer): string {
  // SHA-1, a travers une annotation de type.
  const digest: Hash = createHash('sha1');
  return digest.update(payload).digest('hex');
}

export function exchange(): crypto.ECDH {
  // ECDH.
  return crypto.createECDH('prime256v1');
}

export function generic<T extends Buffer>(payload: T): string {
  // SHA-256, dans une fonction generique.
  return crypto.createHash('sha256').update(payload).digest('hex');
}
