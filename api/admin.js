'use strict';
const { createHandler } = require('../lib/handler');
module.exports = createHandler('admin');
module.exports.config = { api: { bodyParser: false } };
