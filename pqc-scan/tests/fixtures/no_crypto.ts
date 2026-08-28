/**
 * Fixture: aucun usage cryptographique, avec annotations de type.
 *
 * Les noms choisis ici ressemblent a des appels crypto sans en etre. La lecture
 * des memes constructions a travers les annotations de type est verifiee par
 * `legacy_crypto.ts`, qui contient de vrais appels.
 */

interface Digest {
  sha1(): string;
}

const crypto = {
  createHash(_name: string): string {
    return 'not a hash';
  },
};

export function summarise(records: string[]): string {
  const payload: Record<string, unknown> = {
    rsa: records.length,
    padding: 'none',
    hashes: ['a', 'b'],
  };
  return JSON.stringify(payload);
}

export function report(digest: Digest): string {
  // Methode d'un objet local, pas node:crypto.
  return digest.sha1();
}

export function local(): string {
  // Objet local qui porte le meme nom que le module. Le detecteur ne resout
  // pas les imports : c'est une limite connue, documentee dans ARCHITECTURE.md.
  return crypto.createHash('nothing');
}
