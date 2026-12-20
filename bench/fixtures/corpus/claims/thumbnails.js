const crypto = require("crypto");

// Three MD5 and SHA-1 calls that protect nothing. None is a problem to fix; each is still listed in the inventory.
function variantName(buffer) {
  return crypto.createHash("md5").update(buffer).digest("hex");
}

function etagFor(body) {
  return crypto.createHash("sha1").update(body).digest("base64");
}

function shardFor(customerId) {
  return parseInt(crypto.createHash("md5").update(customerId).digest("hex").slice(0, 4), 16) % 16;
}

module.exports = { variantName, etagFor, shardFor };
