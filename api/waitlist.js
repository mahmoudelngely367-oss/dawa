'use strict';
const { createHandler } = require('../lib/handler');
module.exports = createHandler('waitlist');
module.exports.config = { api: { bodyParser: false } };
