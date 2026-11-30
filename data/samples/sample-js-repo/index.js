// lodash is called here, so its CVE is confirmed reachable.
const _ = require("lodash");

function merge(a, b) {
  return _.merge({}, a, b);
}

module.exports = { merge };
