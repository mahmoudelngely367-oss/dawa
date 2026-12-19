'use strict';
const { createHandler } = require('../lib/handler');
module.exports = createHandler('donate');
module.exports.config = { api: { bodyParser: false } };
