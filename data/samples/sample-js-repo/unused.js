// qs is imported but never called, so its CVE must be filtered out.
const qs = require("qs");

function idle() {
  return "idle";
}

module.exports = { idle, qs };
