const { encrypt } = require("./cipher");
const { LEGACY_ALG, CURRENT_ALG } = require("./settings");

function exportOld(buf, key, iv) {
  return encrypt(buf, LEGACY_ALG, key, iv);
}

function exportNew(buf, key, iv) {
  return encrypt(buf, CURRENT_ALG, key, iv);
}

module.exports = { exportOld, exportNew };
