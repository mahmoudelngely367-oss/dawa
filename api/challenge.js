'use strict';
const { createHandler } = require('../lib/handler');
module.exports = createHandler('challenge');
module.exports.config = { api: { bodyParser: false } };
