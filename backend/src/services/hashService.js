const fs = require("fs");
const crypto = require("crypto");

function hashFile(filePath, algorithm) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash(algorithm);
    const stream = fs.createReadStream(filePath);

    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => resolve(hash.digest("hex")));
    stream.on("error", reject);
  });
}

async function computeHashes(filePath) {
  const [md5, sha256] = await Promise.all([
    hashFile(filePath, "md5"),
    hashFile(filePath, "sha256"),
  ]);

  return { md5, sha256 };
}

module.exports = { computeHashes };