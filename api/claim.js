'use strict';
const { createHandler } = require('../lib/handler');
module.exports = createHandler('claim');
module.exports.config = { api: { bodyParser: false } };
