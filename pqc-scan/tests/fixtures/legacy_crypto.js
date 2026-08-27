/**
 * Fixture: usages cryptographiques a detecter en JavaScript.
 *
 * Ce fichier n'est pas execute. Chaque appel commente doit produire exactement
 * un constat, et les trois derniers ne doivent en produire aucun.
 */

const crypto = require('node:crypto');
const { createHash } = require('node:crypto');
const forge = require('node-forge');

function fingerprint(payload) {
  // SHA-1, nomme par un litteral.
  return crypto.createHash('sha1').update(payload).digest('hex');
}

function checksum(payload) {
  // SHA-256, forme deconstruite a l'import.
  return createHash('sha256').update(payload).digest('hex');
}

function exchange() {
  // ECDH.
  return crypto.createECDH('prime256v1');
}

function negotiate() {
  // DH, parametres classiques.
  return crypto.createDiffieHellman(2048);
}

function buildKeys() {
  // RSA, usage indetermine au site de generation.
  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
}

async function webFingerprint(data) {
  // SHA-1 via WebCrypto.
  return crypto.subtle.digest('SHA-1', data);
}

function forgeChecksum(payload) {
  // SHA-256 via node-forge.
  return forge.md.sha256.create().update(payload).digest().toHex();
}

function configurable(payload, config) {
  // L'algorithme arrive par une variable. Aucun constat attendu : le rapporter
  // supposerait une valeur que le fichier ne contient pas.
  return crypto.createHash(config.digest).update(payload).digest('hex');
}

function computed(payload) {
  // Acces calcule. Aucun constat attendu.
  return crypto['createHash']('sha1').update(payload).digest('hex');
}

async function webKey() {
  // subtle.generateKey prend un objet, pas une chaine. Volontairement absent
  // de la table : lire la propriete name d'un objet litteral est un autre
  // travail, et deduire l'algorithme du seul callee serait une invention.
  return crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5' }, true, ['sign']);
}

module.exports = {
  fingerprint,
  checksum,
  exchange,
  negotiate,
  buildKeys,
  webFingerprint,
  forgeChecksum,
  configurable,
  computed,
  webKey,
};
