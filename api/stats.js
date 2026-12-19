'use strict';
const { createHandler } = require('../lib/handler');
module.exports = createHandler('stats');
module.exports.config = { api: { bodyParser: false } };
