'use strict';
const { createHandler } = require('../lib/handler');
module.exports = createHandler('report');
module.exports.config = { api: { bodyParser: false } };
