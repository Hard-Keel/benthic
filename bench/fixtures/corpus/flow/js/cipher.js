const crypto = require("crypto");

function encrypt(data, alg, key, iv) {
  const c = crypto.createCipheriv(alg, key, iv); // expect: DES
  return Buffer.concat([c.update(data), c.final()]);
}

module.exports = { encrypt };
