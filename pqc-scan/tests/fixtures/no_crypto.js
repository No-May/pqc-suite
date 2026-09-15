/**
 * Fixture: aucun usage cryptographique, sur des constructions qui y ressemblent.
 *
 * Le pendant positif est `legacy_crypto.js`. Sans cette fixture, JavaScript
 * etait le seul des cinq langages dont rien ne verifiait le silence.
 */

const crypto = {
  createHash(_name) {
    return 'not a hash';
  },
};

function summarise(records) {
  return JSON.stringify({
    rsa: records.length,
    padding: 'none',
    hashes: ['a', 'b'],
  });
}

function report(digest) {
  // Methode d'un objet local, pas node:crypto.
  return digest.sha1();
}

function local() {
  // Objet local qui porte le meme nom que le module. Le detecteur ne resout pas
  // les imports : c'est une limite connue, documentee dans ARCHITECTURE.md. Ce
  // qui evite le constat ici est l'argument, absent de la table des algorithmes.
  return crypto.createHash('nothing');
}

module.exports = { summarise, report, local };
